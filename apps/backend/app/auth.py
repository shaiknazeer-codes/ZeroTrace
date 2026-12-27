import os
import re
import secrets
from hashlib import sha256
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr
from redis import Redis
from sqlalchemy import text

from app.db import engine
from app.config import redis_url, secret

router = APIRouter(prefix="/api")
sessions = Redis.from_url(redis_url(), decode_responses=True,
                          socket_connect_timeout=2, socket_timeout=2)


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=320, pattern=r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
    password: SecretStr = Field(min_length=1, max_length=1024)


def throttle(key, maximum, seconds=60):
    used = sessions.eval("""
        local n=redis.call('INCR',KEYS[1])
        if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end
        return n
    """,1,"zt:request:"+key,seconds)
    if used > maximum:
        raise HTTPException(429,"Try again later")


def login_limit(email):
    throttle("auth",240)
    throttle("email:"+sha256(email.casefold().encode()).hexdigest(),12,900)


def provider(path, payload=None, token=None):
    url = os.getenv("SUPABASE_URL", "").rstrip("/")
    key = secret("SUPABASE_PUBLISHABLE_KEY")
    if not re.fullmatch(r"https://[a-z0-9-]+\.supabase\.co",url) or not key.startswith("sb_publishable_"):
        raise HTTPException(503, "Authentication unavailable")
    headers = {"apikey": key}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        response = httpx.request("GET" if path == "user" else "POST",
                                 f"{url}/auth/v1/{path}", headers=headers,
                                 json=payload, timeout=8, trust_env=False, follow_redirects=False)
        if response.status_code == 429:
            raise HTTPException(429, "Try again later")
        if response.status_code >= 500:
            raise HTTPException(503, "Authentication unavailable")
        if response.is_error or response.is_redirect:
            raise HTTPException(401, "Authentication failed")
        result = response.json() if response.content else {}
        if not isinstance(result,dict):
            raise ValueError
        return result
    except (httpx.HTTPError, ValueError):
        raise HTTPException(503, "Authentication unavailable") from None


def identity(token):
    user = provider("user", token=token)
    if (not user.get("email_confirmed_at") or not isinstance(user.get("email"),str)
            or not user["email"] or user.get("is_anonymous")):
        raise HTTPException(401, "Confirmed email required")
    try:
        return UUID(user["id"]), user["email"]
    except (KeyError, TypeError, ValueError):
        raise HTTPException(401, "Invalid identity") from None


def session_key(handle):
    return "zt:session:" + sha256(handle.encode()).hexdigest()


def current(authorization: str = Header("")):
    scheme, _, handle = authorization.partition(" ")
    if scheme.lower() != "bearer" or not re.fullmatch(r"[A-Za-z0-9_-]{43}",handle):
        raise HTTPException(401, "Sign in required")
    key = session_key(handle)
    token = sessions.get(key)
    if not token:
        raise HTTPException(401, "Session expired")
    throttle(key,240)
    uid, email = identity(token)
    return uid, email, key, token


def scope(conn, uid, requested=None):
    conn.execute(text("SELECT set_config('zt.actor',:uid,true)"), {"uid": str(uid)})
    query = "SELECT tenant_id FROM memberships WHERE user_id=:uid"
    if requested is not None:
        query += " AND tenant_id=:requested"
    tenant = conn.scalar(text(query + " ORDER BY tenant_id LIMIT 1"),
                         {"uid": uid, "requested": requested})
    if not tenant:
        raise HTTPException(403, "Workspace unavailable")
    conn.execute(text("SELECT set_config('zt.tenant',:id,true)"), {"id": str(tenant)})
    return tenant


def record(conn, uid, tenant, action):
    conn.execute(text("""INSERT INTO audit_events(actor,tenant_id,action)
                         VALUES(:uid,:tenant,:action)"""), locals())


@router.post("/register", status_code=202)
def register(body: Credentials):
    login_limit(body.email)
    password = body.password.get_secret_value()
    if len(password) < 15 or len(set(password.strip().lower())) < 5:
        raise HTTPException(422,"Use at least 15 characters and avoid repetition")
    provider("signup", {"email": body.email, "password": body.password.get_secret_value()})
    return {"status": "check_email"}


@router.post("/login")
def login(body: Credentials):
    login_limit(body.email)
    result = provider("token?grant_type=password",
                      {"email": body.email, "password": body.password.get_secret_value()})
    token = result.get("access_token")
    if (not isinstance(token,str) or not token or type(result.get("expires_in")) is not int
            or result["expires_in"]<=0):
        raise HTTPException(401, "Login failed")
    uid, email = identity(token)
    with engine.begin() as conn:
        conn.execute(text("SELECT set_config('zt.actor',:uid,true)"), {"uid": str(uid)})
        conn.execute(text("SELECT onboard(:email)"), {"email": email})
        record(conn, uid, scope(conn, uid), "login")
    handle = secrets.token_urlsafe(32)
    ttl = min(int(result["expires_in"]), 3600)
    sessions.set(session_key(handle), token, ex=ttl)
    return {"session": handle, "expires_in": ttl}


@router.post("/logout")
def logout(authorization: str = Header("")):
    scheme, _, handle = authorization.partition(" ")
    if scheme.lower() != "bearer" or not re.fullmatch(r"[A-Za-z0-9_-]{43}",handle):
        raise HTTPException(401, "Sign in required")
    token = sessions.getdel(session_key(handle))
    if not token:
        raise HTTPException(401, "Session expired")
    uid, _ = identity(token)
    with engine.begin() as conn:
        record(conn, uid, scope(conn, uid), "logout")
    provider("logout?scope=local", token=token)
    return {"status": "signed_out"}


def dashboard(user, requested=None):
    uid, email, *_ = user
    with engine.begin() as conn:
        tenant = scope(conn, uid, requested)
        name = conn.scalar(text("SELECT name FROM tenants WHERE id=:id"), {"id": tenant})
        if not name:
            raise HTTPException(403, "Workspace unavailable")
        events = conn.execute(text("""
            SELECT e.id,e.action,e.occurred_at,t.hostname FROM audit_events e
            LEFT JOIN targets t ON t.id=e.target_id WHERE e.tenant_id=:id
            ORDER BY occurred_at DESC,id LIMIT 20
        """), {"id": tenant}).mappings().all()
        return {"email": email, "workspace": {"id": tenant, "name": name}, "events": events}


@router.get("/me")
def me(user=Depends(current)):
    return dashboard(user)


@router.get("/workspaces/{workspace_id}")
def workspace(workspace_id: UUID, user=Depends(current)):
    return dashboard(user, workspace_id)
