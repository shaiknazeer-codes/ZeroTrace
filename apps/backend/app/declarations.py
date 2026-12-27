"""Offline owner observations only. No arbitrary headers, cookies or URLs."""
from datetime import date
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, model_validator

VERSION = "owner-1.0"


class Metadata(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hostname: str = Field(max_length=242)
    observed: date = Field(strict=False)
    protocol: Literal["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"] | None = None
    valid_from: date | None = None
    valid_until: date | None = None
    trusted: StrictBool | None = None
    matches: StrictBool | None = None
    hsts: StrictBool | None = None
    csp: StrictBool | None = None
    referrer: StrictBool | None = None
    nosniff: StrictBool | None = None
    secure: StrictBool | None = None
    http_only: StrictBool | None = None
    same_site: StrictBool | None = None

    @model_validator(mode="after")
    def validate_dates(self):
        if self.observed > date.today():
            raise ValueError("Future observation")
        if self.valid_from and self.valid_until and self.valid_from > self.valid_until:
            raise ValueError("Invalid interval")
        return self


def evaluate(data: Metadata):
    checks = []

    def add(rule, label, value, severity="low", detail=None):
        status = "inconclusive" if value is None else "pass" if value else "observed"
        evidence = detail or ("Unknown" if value is None else "Yes" if value else "No")
        checks.append(dict(rule=rule, label=label, outcome=status,
                           severity=severity if status == "observed" else None,
                           evidence=f"Owner report · {data.observed} · {evidence}"))

    add("TLS01", "TLS 1.2 or 1.3 negotiated",
        data.protocol in ("TLSv1.2", "TLSv1.3") if data.protocol else None, "medium", data.protocol)
    start, end = data.valid_from, data.valid_until
    valid = None
    if data.trusted is False or data.matches is False or (end and data.observed > end) or (
            start and data.observed < start):
        valid = False
    elif start and end and start < data.observed < end and data.trusted and data.matches:
        valid = True
    add("TLS02", "Trusted, matching certificate within validity dates", valid, "high",
        f"Trust: {data.trusted} · match: {data.matches} · {start} to {end}".replace("None","unknown"))
    for code, label, value in [
        ("HDR01", "Strict-Transport-Security", data.hsts),
        ("HDR02", "Content-Security-Policy", data.csp),
        ("HDR03", "Referrer-Policy", data.referrer),
        ("HDR04", "X-Content-Type-Options", data.nosniff)
    ]:
        add(code, label + " present", value)
    for code, label, value in [("CK01","Secure",data.secure), ("CK02","HttpOnly",data.http_only),
                               ("CK03","SameSite",data.same_site)]:
        add(code, "All observed cookies declare " + label, value)
    return checks, round(100 * sum(c["outcome"] != "inconclusive" for c in checks) / len(checks))
