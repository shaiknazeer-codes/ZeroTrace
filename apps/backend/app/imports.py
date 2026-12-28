"""Bounded local parsing. No raw report fields are rendered or dereferenced."""
import hashlib
import json
import re
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool

from app import auth, scans, targets, packages, weaknesses, security

router = APIRouter(prefix="/api")
MAX_BYTES = 256 * 1024
SECRET = re.compile(
    r"(?i)(?:password|passwd|secret|bearer|api[_ -]?key|access[_ -]?token|private[_ -]?key|"
    r"gh[pousr]_|\bsk[-_]|sb_(?:publishable|secret)_|AKIA[A-Z0-9]{16}|[a-z0-9_]{32,}|eyJ[A-Za-z0-9_-]+\.)"
)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Finding(Strict):
    owasp: str | None = Field(default=None,pattern=r"^A(0[1-9]|10)$")
    cwe: Literal["CWE-89", "CWE-79"] | None = None
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$")
    title: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9 .,()_-]{0,119}$")
    severity: Literal["critical", "high", "medium", "low", "info"]
    occurrences: int = Field(default=1, ge=1, le=1000000)
    # Accepted for interoperability but deliberately never persisted.
    evidence: str | None = Field(default=None, max_length=4096)


class Report(Strict):
    format: Literal["zerotrace-1"]
    hostname: str = Field(max_length=242)
    findings: list[Finding] = Field(min_length=1, max_length=200)


class Component(BaseModel):
    purl: str | None = Field(default=None, max_length=512)
    model_config = ConfigDict(strict=True, extra="ignore")
    type: Literal["library","application","framework","container","operating-system","firmware","platform"]
    name: str = Field(pattern=r"^@?[A-Za-z0-9][A-Za-z0-9_.+-]{0,79}(/[A-Za-z0-9_.+-]{1,64})?$")
    group: str | None = Field(default=None, pattern=r"^@?[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
    version: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,63}$")
    components: list = Field(default_factory=list, max_length=0)


class Inventory(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore")
    bomFormat: Literal["CycloneDX"]
    specVersion: Literal["1.5","1.6"]
    version: int = Field(ge=1)
    components: list[Component] = Field(min_length=1, max_length=200)


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate key")
    return result


def reject(value):
    raise ValueError("Invalid constant")


def parse(raw, hostname):
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject)
        if not isinstance(doc, dict) or set(doc).intersection(
                {"source", "tenant_id", "actor", "grant_id", "target_id"}):
            raise ValueError
        checks = []
        if "bomFormat" in doc:
            inventory = Inventory.model_validate(doc)
            version = "cyclonedx-" + inventory.specVersion
            for component in inventory.components:
                name = (component.group + "/" if component.group else "") + component.name
                identity = f"{component.type}:{name}:{component.version}"
                checks.append(dict(rule=identity, label=name, severity=None, outcome="inventory",
                                   package=packages.coordinate(component, name),
                                   evidence=f"{component.type} · {component.version}"))
        else:
            report = Report.model_validate(doc)
            if report.hostname != hostname:
                raise ValueError
            version = report.format
            for f in report.findings:
                weaknesses.classify(f.title, f.cwe)
                checks.append(dict(rule=f.id, label=f.title, severity=f.severity,
                                   outcome="observed", evidence=f"Reported occurrences: {f.occurrences}"))
                if f.cwe:
                    checks[-1]["cwe"] = f.cwe
                if f.owasp:
                    checks[-1]["owasp"] = f.owasp
                    if security.mapped("import",checks[-1])[0] != f.owasp:
                        raise ValueError("Conflicting OWASP category")
        if len({r["rule"] for r in checks}) != len(checks) or any(
                SECRET.search(r["rule"]) or SECRET.search(r["label"]) for r in checks):
            raise ValueError
        return version, checks
    except (ValueError, RecursionError, OverflowError):
        raise HTTPException(422, "Unsupported, unsafe or mismatched document") from None


def store(target, actor, raw):
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn, actor)
        row = targets.locked(conn, tenant, target)
        targets.require_grant(conn, actor, tenant, target, row["hostname"], row["grant_id"])
        targets.limit(f"imports:{tenant}", 20)
        version, checks = parse(raw, row["hostname"])
        scans.expire(conn)
        scan = conn.scalar(text("""
            INSERT INTO assessments(tenant_id,target_id,actor,grant_id,ruleset,source,file_sha256)
            VALUES(:tenant,:target,:actor,:grant,:version,'import',:digest)
            ON CONFLICT DO NOTHING RETURNING id
        """), {"tenant": tenant, "target": target, "actor": actor, "grant": row["grant_id"],
               "version": version, "digest": hashlib.sha256(raw).hexdigest()})
        if not scan:
            raise HTTPException(409, "Target busy")
        conn.execute(text("""
            UPDATE assessments SET started_at=created_at,finished_at=clock_timestamp(),
                checks=CAST(:checks AS jsonb),status='completed' WHERE id=:scan
        """), {"checks": json.dumps(checks), "scan": scan})
        return scans.get(conn, scan)


@router.post("/targets/{target}/imports", status_code=201)
async def upload(target: UUID, request: Request, user=Depends(auth.current)):
    if (request.headers.get("content-type","").split(";")[0].strip().lower() != "application/json"
            or request.headers.get("content-encoding","identity") != "identity"):
        raise HTTPException(415, "Uncompressed JSON required")
    data = bytearray()
    async for part in request.stream():
        if len(data) + len(part) > MAX_BYTES:
            raise HTTPException(413, "File too large")
        data.extend(part)
    return await run_in_threadpool(store, target, user[0], bytes(data))


class Decision(Strict):
    rule: str = Field(min_length=1, max_length=48)
    status: Literal["open","in_progress","resolved","accepted"]


@router.post("/scans/{scan}/remediation")
def update(scan: UUID, body: Decision, user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn, user[0])
        row = scans.get(conn, scan)
        if not any(c["rule"] == body.rule and c["outcome"] == "observed" for c in row["checks"]):
            raise HTTPException(404, "Finding unavailable")
        conn.execute(text("""
            INSERT INTO remediation_events(tenant_id,assessment_id,rule,actor,status)
            VALUES(:tenant,:scan,:rule,:actor,:status)
        """), {"tenant": tenant, "scan": scan, "actor": user[0], **body.model_dump()})
        return body
