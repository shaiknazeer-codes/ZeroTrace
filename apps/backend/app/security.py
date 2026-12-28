"""Read-only activity projection for current workspace grants."""
from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import text

from app import auth, report_guidance, weaknesses

router = APIRouter(prefix="/api")

CATEGORIES = {
    "A01":"Broken Access Control", "A02":"Security Misconfiguration",
    "A03":"Software Supply Chain Failures", "A04":"Cryptographic Failures",
    "A05":"Injection", "A06":"Insecure Design", "A07":"Authentication Failures",
    "A08":"Software or Data Integrity Failures", "A09":"Security Logging and Alerting Failures",
    "A10":"Mishandling of Exceptional Conditions",
}


def mapped(source, check):
    if source == "import":
        category = weaknesses.classify(check["label"],check.get("cwe"))
        if category:
            return "A05", category["cwe"] + " · " + category["basis"]
        rule = report_guidance.ALIASES.get(" ".join(check["label"].lower().split()),"")
    else:
        rule = check["rule"]
    if rule in ("TLS01","TLS02"):
        return "A04", "TLS control"
    if rule in ("HDR01","HDR02","HDR03","HDR04","CK01","CK02","CK03"):
        return "A02", "Matched control title" if source=="import" else "Configuration control"
    if source=="import" and check.get("owasp") in CATEGORIES:
        return check["owasp"], "Supplied by importer"
    return "other", "Unmapped"


ACTIVE = """
    JOIN targets t ON t.tenant_id=a.tenant_id AND t.id=a.target_id
      AND t.grant_id=a.grant_id AND t.revoked_at IS NULL AND t.verified_until>statement_timestamp()
    WHERE a.tenant_id=:tenant AND a.status IN ('completed','partial')
"""


@router.get("/security")
def security(user=Depends(auth.current)):
    today=datetime.now(timezone.utc).date()
    start=today-timedelta(days=90)
    params={"start":datetime.combine(start,datetime.min.time(),tzinfo=timezone.utc)}
    activity=[]
    with auth.engine.begin() as conn:
        params["tenant"]=auth.scope(conn,user[0])
        rows=conn.execute(text("""
            SELECT a.id, a.created_at, a.source, a.ruleset, t.hostname, a.checks,
            coalesce((SELECT jsonb_object_agg(rule,status) FROM (
                SELECT DISTINCT ON (rule) rule,status FROM remediation_events
                WHERE assessment_id=a.id AND tenant_id=a.tenant_id ORDER BY rule,id DESC
            ) latest),'{}'::jsonb) AS decisions
            FROM assessments a """+ACTIVE+"""
            AND a.created_at>=:start ORDER BY a.created_at DESC,a.id LIMIT 201
        """),params).mappings().all()
        for row in rows[:200]:
            counts=Counter()
            pending=Counter()
            bases={}
            for c in row["checks"]:
                if c["outcome"]!="observed":
                    continue
                code,basis=mapped(row["source"],c)
                counts[code]+=1
                if row["decisions"].get(c["rule"],"open") in ("open","in_progress"):
                    pending[code]+=1
                bases.setdefault(code,set()).add(basis)
            activity.append({"day":row["created_at"].astimezone(timezone.utc).date(),
                             "host":row["hostname"],"source":row["source"],"record":row["id"],
                             "kind":row["ruleset"],"counts":dict(counts),"pending":dict(pending),
                             "basis":{k:sorted(v) for k,v in bases.items()}})
        edits=conn.execute(text("""
            SELECT (e.changed_at AT TIME ZONE 'UTC')::date AS day, t.hostname AS host,
                   a.source, e.status AS decision, count(*) AS total
            FROM remediation_events e JOIN assessments a
              ON a.id=e.assessment_id AND a.tenant_id=e.tenant_id """+ACTIVE+"""
              AND e.changed_at>=:start GROUP BY 1,2,3,4 ORDER BY 1 DESC LIMIT 1001
        """),params).mappings().all()
    return {"start":start,"end":today,"categories":CATEGORIES,"records":activity,
            "changes":[dict(e) for e in edits[:1000]],"limited":len(rows)>200 or len(edits)>1000}
