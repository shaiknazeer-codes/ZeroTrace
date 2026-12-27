"""Offline reviews. No website, provider or uploaded-content execution."""
import json
from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import text

from app import auth, targets, scans
from app.report_data import SEVERITIES
from app.worker import queue

router = APIRouter(prefix="/api/reviews")
SCHEDULE = "zt:review:daily:v1"
DAY = 86400


def certificate(expiry, now):
    if not expiry:
        return "unknown"
    remaining = expiry-now
    if remaining <= timedelta():
        return "expired"
    if remaining <= timedelta(days=7):
        return "urgent"
    if remaining <= timedelta(days=30):
        return "renew"
    return "current"


def latest_cert(conn, target):
    row = conn.execute(text("""SELECT certificate_until,finished_at FROM monitor_checks
        WHERE target_id=:target AND certificate_until IS NOT NULL AND finished_at IS NOT NULL
        ORDER BY finished_at DESC LIMIT 1"""), {"target": target}).mappings().first()
    expiry = row["certificate_until"] if row else None
    return {"status": certificate(expiry, targets.now()),
            "expires": expiry.isoformat() if expiry else None,
            "observed": row["finished_at"].isoformat() if row else None}


def analyze(conn, site):
    # Select one record per evidence family before reading any JSON.
    ids = conn.execute(text("""SELECT DISTINCT ON (family) id,
        CASE WHEN source='owner' THEN 'owner'
             WHEN ruleset LIKE 'cyclonedx-%' THEN 'inventory' ELSE 'import' END AS family
        FROM assessments WHERE target_id=:id AND tenant_id=:tenant_id AND grant_id=:grant_id
          AND source IN ('owner','import') AND status IN ('completed','partial')
        ORDER BY family, created_at DESC,id DESC"""), dict(site)).all()
    counts = dict.fromkeys(SEVERITIES, 0)
    states = dict.fromkeys(("open","in_progress","resolved","accepted"), 0)
    records = []
    dependencies = None
    for ident, family in ids:
        row = scans.get(conn, ident)
        record = {"id": str(ident), "family": family, "created": row["created_at"].isoformat(),
                  "unknown": 0, "active": 0, "checks": len(row["checks"])}
        records.append(record)
        if family == "inventory":
            saved = conn.execute(text("""SELECT created_at,result FROM enrichments
                WHERE assessment_id=:id AND kind='dependencies' ORDER BY id DESC LIMIT 1"""),
                {"id": ident}).mappings().first()
            matches = dict.fromkeys(("confirmed","uncertain","unknown","no_match"), 0)
            if saved:
                for item in saved["result"]["items"]:
                    matches[item["status"]] += 1
            else:
                matches["unknown"] = len(row["checks"])
            dependencies = {"counts": matches, "checked": saved["created_at"].isoformat() if saved else None}
            continue
        for check in row["checks"]:
            if check["outcome"] == "inconclusive":
                record["unknown"] += 1
            if check["outcome"] != "observed":
                continue
            state = row["remediation"].get(check["rule"], "open")
            states[state] += 1
            if state in ("open","in_progress"):
                counts[check["severity"]] += 1
                record["active"] += 1
    return {"revision":"offline-1", "records":records, "active":counts, "workflow":states,
            "dependencies":dependencies, "certificate":latest_cert(conn, site["id"])}


def save(conn, site, scheduled):
    data = analyze(conn, site)
    conn.execute(text("""INSERT INTO evidence_reviews(tenant_id,target_id,grant_id,scheduled,summary)
        VALUES(:tenant_id,:id,:grant_id,:scheduled,CAST(:summary AS jsonb))"""),
        {**site, "scheduled": scheduled, "summary": json.dumps(data)})


def key(actor, site):
    return ":".join(map(str,(actor,site["tenant_id"],site["id"],site["grant_id"])))


@router.get("")
def dashboard(user=Depends(auth.current)):
    actor = user[0]
    with auth.engine.begin() as conn:
        auth.scope(conn, actor)
        sites = conn.execute(text("""SELECT id,tenant_id,hostname,grant_id FROM targets
            WHERE revoked_at IS NULL AND grant_id IS NOT NULL AND verified_until>clock_timestamp()
            ORDER BY hostname""")).mappings()
        result = []
        for site in sites:
            score = auth.sessions.zscore(SCHEDULE, key(actor,site))
            history = conn.execute(text("""SELECT created_at,scheduled,summary FROM evidence_reviews
                WHERE target_id=:id ORDER BY created_at DESC LIMIT 10"""), dict(site)).mappings().all()
            result.append({"id":site["id"], "hostname":site["hostname"],
                           "next":datetime.fromtimestamp(score,timezone.utc) if score else None,
                           "certificate":latest_cert(conn,site["id"]), "history":history})
        return result


@router.post("/{target}/{operation}")
def change(target: UUID, operation: Literal["now","daily","stop"], user=Depends(auth.current)):
    actor = user[0]
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn,actor)
        site = targets.locked(conn,tenant,target)
        targets.require_grant(conn,actor,tenant,target,site["hostname"],site["grant_id"])
        token = key(actor,site)
        if operation == "stop":
            auth.sessions.zrem(SCHEDULE,token)
        else:
            targets.limit(f"reviews:{tenant}", 30)
            targets.limit(f"reviews:{target}", 8)
            if operation == "daily":
                auth.sessions.zadd(SCHEDULE,{token:targets.now().timestamp()},nx=True)
            else:
                save(conn,site,False)
    return {"action":operation}


@queue.task(name="zerotrace.review_due", shared=False, soft_time_limit=40, time_limit=50)
def due():
    for token in auth.sessions.zrangebyscore(SCHEDULE,"-inf",targets.now().timestamp(),start=0,num=25):
        try:
            actor, tenant, target, grant = map(UUID,token.split(":"))
            with auth.engine.begin() as conn:
                auth.scope(conn,actor,tenant)
                site = targets.locked(conn,tenant,target)
                targets.require_grant(conn,actor,tenant,target,site["hostname"],grant)
                score = auth.sessions.zscore(SCHEDULE,token)
                if score is None or score > targets.now().timestamp():
                    continue
                # A worker restart after committing must not duplicate the same run.
                prior = conn.scalar(text("""SELECT max(created_at) FROM evidence_reviews
                    WHERE actor=zt_actor() AND target_id=:target AND scheduled"""), {"target":target})
                if not prior or prior.timestamp() < score:
                    save(conn,site,True)
            auth.sessions.zadd(SCHEDULE,{token:targets.now().timestamp()+DAY},xx=True)
        except (HTTPException, ValueError):
            auth.sessions.zrem(SCHEDULE,token)
