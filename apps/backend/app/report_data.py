"""A closed set of export fields, shared by the preview and both downloads."""
import re
import unicodedata
from datetime import timezone

from fastapi import HTTPException
from sqlalchemy import text

from app import advisories, report_guidance, weaknesses
from app.imports import SECRET

SEVERITIES = ("critical", "high", "medium", "low", "info")
SOURCE = {
    "fixture": "Synthetic simulation. The sample does not describe the target.",
    "owner": "Owner-supplied observations. ZeroTrace did not verify them independently.",
    "import": "Imported report. Findings reflect the submitting source.",
}
SENSITIVE = re.compile(
    r"(?i)(?:https?://|www\.|[<>\x00-\x1f]|\b(?:authorization|sessionid|cookie|token|key)"
    r"\s*[:=]|[\w.+-]+@[\w.-]+\.[a-z]{2,}|\b(?:sk_|ghp_|sb_publishable_)|"
    r"\b[A-Za-z0-9+/_-]{25,}={0,2}\b)"
)


def clean(value):
    value = unicodedata.normalize("NFKC", str(value))
    if not value.isprintable() or SECRET.search(value) or SENSITIVE.search(value):
        return "[redacted]"
    return value[:700]


def stamp(value):
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def additions(conn, scan):
    # Latest saved result for each slot. Keep the summary first and bound output size.
    return conn.execute(text("""
        SELECT * FROM (
            SELECT DISTINCT ON(kind,slot) kind,slot,revision,created_at,result
            FROM enrichments WHERE assessment_id=:id ORDER BY kind,slot,id DESC
        ) latest ORDER BY slot=0 DESC,created_at DESC LIMIT 22
    """), {"id":scan}).mappings().all()


def snapshot(row, extras, report_id, generated):
    row = weaknesses.describe(row)
    source = row["source"]
    inventory = row["ruleset"].startswith("cyclonedx-")
    if not 1 <= len(row["checks"]) <= 200:
        raise HTTPException(413, "Record exceeds report limits")
    findings = {s:[] for s in SEVERITIES}
    other, ai, packages = [], [], []
    refs = {f"E{i}" for i in range(1, len(row["checks"])+1)}
    for i, check in enumerate(row["checks"],1):
        rule = check["rule"]
        item = {"ref":f"E{i}", "rule":clean(rule), "label":clean(check["label"]),
                "outcome":check["outcome"], "evidence":clean(check["evidence"])}
        if check["outcome"] == "observed":
            item["remediation_status"] = row["remediation"].get(rule,"open")
            category = check.get("category") if source == "import" else None
            if category:
                item["category"] = category
                item.update(report_guidance.imported_weakness(category))
            else:
                item.update(report_guidance.explain(source, rule, item["label"]))
            item["recommendation"] = " ".join(item["fix_steps"])
            findings[check["severity"]].append(item)
        else:
            other.append(item)

    advisory_date = None
    limited = False
    for extra in extras:
        result = extra["result"]
        if extra["kind"] == "dependencies":
            advisory_date = stamp(extra["created_at"])
            for package in result["items"]:
                if package["ref"] not in refs:
                    continue
                links = []
                for hit in package["advisories"]:
                    ident = hit["id"]
                    if not advisories.ID.fullmatch(ident) or clean(ident) != ident:
                        continue
                    links.append({"id":ident, "status":hit["status"],
                                  "aliases":[a for a in hit["aliases"] if advisories.CVE.fullmatch(a)],
                                  "reference":"https://osv.dev/vulnerability/"+ident})
                packages.append({"ref":package["ref"],"status":package["status"],
                                 "reason":clean(package["reason"]), "references":links,
                                 "next_step":report_guidance.ADVISORY_ACTIONS[package["status"]]})
            continue
        if len(ai) >= 20:
            limited = True
            continue

        def note(data):
            if not data["refs"] or not set(data["refs"]) <= refs:
                raise HTTPException(409, "Invalid saved evidence references")
            return {"text":clean(data["text"]), "refs":data["refs"]}

        ai.append({"kind":extra["kind"], "date":stamp(extra["created_at"]),
                   "revision":clean(extra["revision"]), "explanation":note(result["explanation"]),
                   "recommendations":[note(n) for n in result["remediation"]],
                   "unverified_hypotheses":[note(n) for n in result["hypotheses"]]})

    ordered = [(level,item) for level in SEVERITIES for item in findings[level]]
    active = [(level,item) for level,item in ordered if item["remediation_status"] in ("open","in_progress")]
    unknown = sum(item["outcome"] == "inconclusive" for item in other)
    if inventory:
        overview = f"Inventory of {len(other)} components. "
        if packages:
            confirmed = sum(item["status"] == "confirmed" for item in packages)
            overview += f"Components with a confirmed advisory match: {confirmed}. Review the references before planning updates."
        else:
            overview += "No advisory review is saved. Check exact versions before drawing conclusions."
    elif active:
        level, first = active[0]
        overview = (f"Findings recorded: {len(ordered)}. Open or in progress: {len(active)}. "
                    f"Start with {first['ref']} ({level} severity).")
    elif ordered:
        overview = "All recorded findings are marked resolved or accepted. Confirm fixes and revisit accepted risks."
    else:
        overview = "No findings were recorded in the supplied evidence. This does not establish that the site is secure."
    if unknown:
        overview += f" Inconclusive checks: {unknown}. Collect the missing observations before treating them as passed."
    if source == "fixture":
        overview = "Practice example only. "+overview

    return {
        "executive_summary":overview, "priority_ref":active[0][1]["ref"] if active else None,
        "schema":"zerotrace-report-1", "report_id":str(report_id),
        "generated_at":stamp(generated), "target":row["hostname"],
        "assessment_id":str(row["id"]), "assessment_date":stamp(row["created_at"]),
        "source":source, "ruleset":row["ruleset"], "file_sha256":row["file_sha256"],
        "provenance":"Imported dependency inventory. Components do not establish vulnerabilities."
                     if inventory else SOURCE[source],
        "notice":"Live automated scanning is not implemented. This report is a saved record.",
        "status":row["status"], "coverage_percent":row["coverage"],
        "total_entries":len(row["checks"]),
        "severity_counts":{level:len(entries) for level,entries in findings.items()},
        "findings":findings, "other_evidence":other, "osv_checked_at":advisory_date,
        "advisories":packages, "ai_insights":ai, "ai_limited":limited,
        "advisory_guidance":(
            "Check each OSV reference against the deployed version. Review supported fixes and test updates. "
            "Package matches do not confirm exploitability. No match cannot establish safety."
            if packages else None)
    }
