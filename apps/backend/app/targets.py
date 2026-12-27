import secrets
from datetime import datetime, timezone
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, StrictBool
from sqlalchemy import text

from app import auth
from app.destination import hostname, verify_dns
from app.file_proof import verify_file

router = APIRouter(prefix="/api/targets")


class Registration(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hostname: str


class Consent(Registration):
    consent: StrictBool


def now():
    return datetime.now(timezone.utc)


def challenge():
    return "zerotrace-verification=" + secrets.token_urlsafe(32)


def limit(key, maximum):
    count = auth.sessions.eval("""
        local n = redis.call('INCR', KEYS[1])
        if n == 1 then redis.call('EXPIRE', KEYS[1], 3600) end
        return n
    """, 1, "zt:limit:" + key)
    if count > maximum:
        raise HTTPException(429, "Hourly limit reached")


def audit(conn, row, action):
    conn.execute(text("""
        INSERT INTO audit_events(actor,tenant_id,target_id,authorization_id,action)
        VALUES(zt_actor(),:tenant_id,:id,:grant_id,:action)
    """), {**row, "action": action})


def locked(conn, tenant, target):
    row = conn.execute(text("""
        SELECT * FROM targets WHERE tenant_id=:tenant AND id=:target FOR UPDATE
    """), {"tenant": tenant, "target": target}).mappings().first()
    if not row:
        raise HTTPException(404, "Target unavailable")
    return row


def state(row):
    if not row["verified_until"]:
        return "pending" if row["challenge_until"] > now() else "expired"
    if row["verified_until"] <= now():
        return "expired"
    if row["revoked_at"]:
        return "revoked"
    return "authorized" if row["grant_id"] else "verified"


def require_grant(conn, actor, tenant, target, host, grant_id):
    """Stored permission only. Never sufficient for external I/O."""
    auth.scope(conn, actor, tenant)
    row = locked(conn, tenant, target)
    if (row["hostname"] != host or row["grant_id"] != grant_id
            or state(row) != "authorized"):
        raise HTTPException(403, "No active authorization")
    return row


def check_proof(row):
    if row["proof_method"] == "file":
        limit("proof-host:" + row["hostname"], 30)
        return verify_file(row["hostname"], row["challenge"])
    return verify_dns(row["hostname"], row["challenge"])


def require_authorization(conn, actor, tenant, target, host, grant_id):
    """Full guard including fresh ownership checks."""
    row = require_grant(conn, actor, tenant, target, host, grant_id)
    addresses = check_proof(row)
    if state(row) != "authorized":
        raise HTTPException(403, "Authorization expired")
    return addresses


@router.get("")
def targets(user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn, user[0])
        rows = conn.execute(text("""
            SELECT * FROM targets WHERE tenant_id=:tenant ORDER BY created_at DESC
        """), {"tenant": tenant}).mappings()
        return [{**r, "status": state(r)} for r in rows]


@router.post("", status_code=201)
def register(body: Registration, user=Depends(auth.current)):
    host = hostname(body.hostname)
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn, user[0])
        limit(f"register:{tenant}", 10)
        row = conn.execute(text("""
            INSERT INTO targets(tenant_id,hostname,challenge,challenge_until)
            VALUES(:tenant,:host,:token,clock_timestamp()+interval '24 hours')
            ON CONFLICT (tenant_id,hostname) DO NOTHING RETURNING *
        """), {"tenant": tenant, "host": host, "token": challenge()}).mappings().first()
        if not row:
            raise HTTPException(409, "Already registered")
        audit(conn, row, "target.registered")
        return {**row, "status": "pending"}


@router.post("/{target}/{operation}")
def change(target: UUID, operation: Literal["renew", "renew-file", "verify", "authorize", "revoke"],
           body: Consent | None = None, user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn, user[0])
        row = locked(conn, tenant, target)
        status = state(row)
        if operation == "revoke":
            if not row["grant_id"] or row["revoked_at"]:
                raise HTTPException(409, "No grant to revoke")
            update = "revoked_at=clock_timestamp()"
            event = "authorization.revoked"
        elif operation in ("renew", "renew-file"):
            limit(f"renew:{target}", 5)
            if status == "authorized":
                raise HTTPException(409, "Revoke first")
            update = """proof_method=:method,challenge=:token,challenge_until=clock_timestamp()+interval '24 hours',
                     verified_until=NULL,grant_id=NULL,granted_at=NULL,granted_by=NULL,revoked_at=NULL"""
            event = "challenge.renewed"
        else:
            if operation == "authorize":
                if not body or not body.consent or body.hostname != row["hostname"]:
                    raise HTTPException(403, "Explicit exact-host consent required")
                if status not in ("verified", "revoked"):
                    raise HTTPException(409, "Verify ownership first")
                update = "grant_id=:grant,granted_at=clock_timestamp(),granted_by=zt_actor(),revoked_at=NULL"
                event = "authorization.granted"
            else:
                if status != "pending":
                    raise HTTPException(409, "Fresh challenge required")
                update = "verified_until=clock_timestamp()+interval '30 days'"
                event = "ownership.verified"
            limit(f"dns:{target}", 5)
            limit(f"dns:{tenant}:total", 50)
            try:
                check_proof(row)
            except HTTPException as exc:
                audit(conn, row, "ownership.failed")
                return JSONResponse({"detail": exc.detail}, status_code=exc.status_code)
            if state(row) != status:
                raise HTTPException(409, "Verification expired")
        changed = conn.execute(text(f"UPDATE targets SET {update} WHERE id=:id RETURNING *"),
                               {"method": "file" if operation == "renew-file" else "dns",
                                "token": challenge(), "grant": uuid4(), "id": target}).mappings().one()
        if operation in ("revoke", "renew", "renew-file"):
            conn.execute(text("""
                UPDATE assessments SET status='cancelled', finished_at=clock_timestamp(),
                    reason='permission changed' WHERE target_id=:id AND status IN ('queued','running')
            """), {"id": target})
        audit(conn, changed, event)
        return {**changed, "status": state(changed)}
