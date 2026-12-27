"""OSV batch hits are candidates, never sufficient proof of version membership."""
import os
import re
from time import monotonic

import httpx
from fastapi import HTTPException

from app import outbound

REVISION = "osv-explicit-1"
ROOT = "https://api.osv.dev/v1/"
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,99}")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}")


def classify(package, record):
    if record.get("withdrawn"):
        return "withdrawn"
    if not isinstance(record.get("affected"), list):
        return "uncertain"
    for entry in record.get("affected", []):
        if not isinstance(entry, dict) or not isinstance(entry.get("package"),dict):
            continue
        p = entry.get("package", {})
        versions = entry.get("versions", [])
        if (p.get("name") == package["name"] and p.get("ecosystem") == package["ecosystem"]
                and isinstance(versions, list) and package["version"] in versions):
            return "confirmed"
    return "uncertain"


def query(checks):
    if os.getenv("OSV_ENABLED") != "true":
        raise HTTPException(503, "Advisory provider disabled")
    items = [{"ref":f"E{i}", "status":"unknown", "advisories":[],
              "reason":"Missing or unsupported versioned package identifier"}
             for i in range(1, len(checks)+1)]
    eligible = [(item, c["package"]) for item,c in zip(items,checks) if c.get("package")]
    if not eligible:
        return {"items":items}
    deadline = monotonic()+11
    queries = [{"package":{"ecosystem":p["ecosystem"],"name":p["name"]},
                "version":p["version"]} for _,p in eligible]
    results = outbound.exchange(ROOT+"querybatch", {"queries":queries}, deadline)["results"]
    if not isinstance(results,list) or len(results) != len(queries):
        raise ValueError("Incomplete batch")
    cache = {}
    total = 0
    for (item,pkg),result in zip(eligible,results):
        if not isinstance(result,dict) or "error" in result:
            item["reason"] = "Provider error"
            continue
        hits = result.get("vulns", [])
        if not isinstance(hits,list) or (result and "vulns" not in result):
            item["reason"] = "Incomplete response"
            continue
        incomplete = bool(result.get("next_page_token"))
        for hit in hits:
            ref = hit.get("id") if isinstance(hit,dict) else None
            if not isinstance(ref,str) or not ID.fullmatch(ref):
                incomplete = True
                continue
            if ref not in cache and len(cache)<12 and monotonic()<deadline:
                try:
                    record = outbound.exchange(ROOT+"vulns/"+ref, None, deadline)
                    cache[ref] = record if record.get("id")==ref else None
                except (httpx.HTTPError, ValueError, TimeoutError):
                    cache[ref] = None
            record = cache.get(ref)
            state = classify(pkg,record) if record else "uncertain"
            if state == "withdrawn":
                continue
            raw_aliases = (record or {}).get("aliases",[])
            aliases = [a for a in (raw_aliases if isinstance(raw_aliases,list) else [])
                       if isinstance(a,str) and CVE.fullmatch(a)][:10]
            if total >= 500:
                incomplete = True
                break
            item["advisories"].append({"id":ref,"status":state,"aliases":aliases})
            total += 1
        statuses = {a["status"] for a in item["advisories"]}
        item["status"] = ("confirmed" if "confirmed" in statuses else "uncertain" if statuses
                          else "unknown" if incomplete else "no_match")
        item["reason"] = "Incomplete advisory list" if incomplete else ""
    return {"items":items}
