"""Local deterministic review. Never accept a URL, transport or raw data from a job."""
from datetime import datetime
from time import monotonic

import httpx

VERSION = "fixture-1.0"
SAMPLE = "https://sample.invalid/"


def sample(request):
    if request.method != "GET" or str(request.url) != SAMPLE:
        raise ValueError("Outside fixture")
    return httpx.Response(200, headers=[
        ("Strict-Transport-Security", "max-age=31536000"),
        ("X-Content-Type-Options", "nosniff"),
        ("Set-Cookie", "sample=discard; Secure; SameSite=Lax"),
    ], extensions={"tls_sample": {
        "protocol": "TLSv1.3", "trusted": True, "matches": True,
        "from": "2025-01-01", "until": "2025-12-31", "observed": "2025-05-01"
    }})


def evaluate(response):
    rows = []

    def check(code, label, result, severity="low", evidence=None):
        outcome = "inconclusive" if result is None else "pass" if result else "observed"
        rows.append(dict(rule=code, label=label, outcome=outcome, evidence=evidence,
                         severity=severity if outcome == "observed" else None))

    tls = response.extensions.get("tls_sample") or {}
    protocol = tls.get("protocol")
    check("TLS01", "TLS 1.2 or 1.3 negotiated",
          protocol in ("TLSv1.2", "TLSv1.3") if protocol else None, "medium",
          protocol if protocol in {"TLSv1.2","TLSv1.3","TLSv1.1","TLSv1"} else None)
    try:
        start, end, at = [datetime.fromisoformat(tls[k]) for k in ("from", "until", "observed")]
        valid = start <= at < end and tls["trusted"] and tls["matches"]
    except (TypeError, KeyError, ValueError):
        valid = None
    check("TLS02", "Trusted, matching certificate within validity dates", valid, "high",
          f"Sample date {at.date()} · expires {end.date()}" if valid is not None else None)
    headers = response.headers if response.is_success else None
    for code, name in [("HDR01","Strict-Transport-Security"), ("HDR02","Content-Security-Policy"),
                       ("HDR03","Referrer-Policy"), ("HDR04","X-Content-Type-Options")]:
        present = bool(headers.get(name, "").strip()) if headers is not None else None
        check(code, name + " present", present, evidence=(
            ("Present" if present else "Missing or empty") if present is not None else None))

    cookies = headers.get_list("set-cookie") if headers is not None else []
    attrs = []
    for cookie in cookies:
        first, *parts = cookie.split(";")
        if "=" not in first or not first.split("=")[0].strip():
            attrs = []
            break
        attrs.append({p.strip().lower() for p in parts})
    for code, flag in [("CK01","Secure"), ("CK02","HttpOnly"), ("CK03","SameSite")]:
        options = {"samesite=strict","samesite=lax","samesite=none"} if flag == "SameSite" else {flag.lower()}
        count = sum(bool(a & options) for a in attrs)
        check(code, "All sample cookies declare " + flag,
              count == len(attrs) if attrs else None,
              evidence=f"{count} of {len(attrs)} cookies" if attrs else None)
    for row in rows:
        row["evidence"] = row["evidence"] or {"pass": "Condition met", "observed": "Condition absent or unmet",
                           "inconclusive": "Insufficient sample data"}[row["outcome"]]
    coverage = round(100 * sum(r["outcome"] != "inconclusive" for r in rows) / len(rows))
    return rows, coverage


def replay():
    started = monotonic()
    with httpx.Client(transport=httpx.MockTransport(sample), trust_env=False,
                      follow_redirects=False, timeout=2) as client:
        response = client.get(SAMPLE)
    if monotonic() - started >= 2:
        raise TimeoutError
    return evaluate(response)
