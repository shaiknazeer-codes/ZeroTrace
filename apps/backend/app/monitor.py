"""Owner-triggered availability monitoring. Queue messages contain IDs only."""
import asyncio
import os
from datetime import timedelta
from uuid import UUID

from celery import Celery
from fastapi import APIRouter, Depends, HTTPException
from pydantic import StrictBool
from redis import RedisError
from sqlalchemy import text

from app import auth, targets
from app.availability import measure
from app.config import redis_url

router = APIRouter(prefix="/api/monitor")
collector = Celery("availability", broker=redis_url(), set_as_current=False)
collector.conf.update(accept_content=["json"], task_ignore_result=True,
                      task_default_queue="availability", worker_prefetch_multiplier=1)


class Request(targets.Consent):
    repeat: StrictBool = False


def allowed(host):
    return bool(host) and os.getenv("MONITOR_HOST", "") == host


def cancel(conn, target):
    conn.execute(text("""UPDATE monitor_checks SET outcome='cancelled',finished_at=clock_timestamp()
        WHERE target_id=:target AND outcome='queued'"""), {"target": target})


@collector.task(shared=False, time_limit=30, soft_time_limit=26)
def observe(actor, tenant, target, record):
    if os.getenv("MONITOR_COLLECTOR") != "true":
        return
    actor, tenant, target, record = map(UUID, (actor, tenant, target, record))
    with auth.engine.begin() as conn:
        auth.scope(conn, actor, tenant)
        site = targets.locked(conn, tenant, target)
        job = conn.execute(text("""SELECT * FROM monitor_checks
            WHERE id=:id AND target_id=:target AND actor=zt_actor() AND outcome='queued'
            AND due_at BETWEEN clock_timestamp()-interval '2 minutes' AND clock_timestamp()
            FOR UPDATE"""), {"id": record, "target": target}).mappings().first()
        if not job:
            return
        result = {"outcome": "blocked", "latency_ms": None, "http_status": None,
                  "certificate_until": None}
        host = site["hostname"]
        if allowed(host):
            try:
                targets.limit("availability-host:"+host, 8)
                args = (conn, actor, tenant, target, host, job["grant_id"])
                addresses = targets.require_authorization(*args)
                targets.require_grant(*args)
                if site["verified_until"] > targets.now()+timedelta(seconds=7):
                    result = asyncio.run(measure(host, addresses[0]))
                    targets.require_grant(*args)
            except (HTTPException, RedisError):
                cancel(conn, target)
        conn.execute(text("""UPDATE monitor_checks SET outcome=:outcome,
            http_status=:http_status,latency_ms=:latency_ms,certificate_until=:certificate_until,
            finished_at=clock_timestamp() WHERE id=:id"""), {**result, "id": record})


@router.post("/{target}", status_code=202)
def start(target: UUID, body: Request, user=Depends(auth.current)):
    actor = user[0]
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn, actor)
        row = targets.locked(conn, tenant, target)
        if not body.consent or body.hostname != row["hostname"] or not allowed(body.hostname):
            raise HTTPException(403, "Exact enabled host and consent required")
        targets.require_grant(conn, actor, tenant, target, body.hostname, row["grant_id"])
        if conn.scalar(text("""SELECT EXISTS(SELECT FROM monitor_checks WHERE target_id=:target
                AND outcome='queued' AND due_at>clock_timestamp()-interval '2 minutes')"""),
                {"target": target}):
            raise HTTPException(409, "Checks already scheduled")
        count = 4 if body.repeat else 1
        if row["verified_until"] <= targets.now()+timedelta(minutes=15*(count-1)+2):
            raise HTTPException(409, "Insufficient authorization time")
        targets.limit(f"monitor:{tenant}", 12)
        targets.limit(f"monitor:{target}", 4)
        jobs = []
        for index in range(count):
            job = conn.execute(text("""INSERT INTO monitor_checks
                (tenant_id,target_id,grant_id,actor,due_at)
                VALUES(:tenant,:target,:grant,zt_actor(),clock_timestamp()+:delay)
                RETURNING id,due_at"""), {"tenant": tenant, "target": target,
                "grant": row["grant_id"], "delay": timedelta(minutes=15*index)}).one()
            jobs.append(job)
    try:
        for job in jobs:
            observe.apply_async(args=list(map(str, (actor, tenant, target, job.id))),
                                queue="availability", eta=job.due_at,
                                expires=job.due_at+timedelta(minutes=2), retry=False)
    except Exception:
        with auth.engine.begin() as conn:
            auth.scope(conn, actor, tenant)
            targets.locked(conn, tenant, target)
            cancel(conn, target)
        raise HTTPException(503, "Queue unavailable") from None
    return {"scheduled": count}


@router.post("/{target}/stop")
def stop(target: UUID, user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn, user[0])
        targets.locked(conn, tenant, target)
        cancel(conn, target)
    return {"stopped": True}


def history(conn, target):
    return conn.execute(text("""SELECT due_at, finished_at, http_status, latency_ms, certificate_until,
        CASE WHEN outcome='queued' AND due_at<clock_timestamp()-interval '2 minutes'
            THEN 'inconclusive' ELSE outcome END AS outcome
        FROM monitor_checks WHERE target_id=:target ORDER BY due_at DESC LIMIT 50"""),
        {"target": target}).mappings().all()


@router.get("")
def list_sites(user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        auth.scope(conn, user[0])
        rows = conn.execute(text("""SELECT id,hostname FROM targets WHERE grant_id IS NOT NULL
            AND revoked_at IS NULL AND verified_until>clock_timestamp() ORDER BY hostname""")).mappings()
        return [{**row, "enabled": allowed(row["hostname"]), "checks": history(conn, row["id"])}
                for row in rows]


@router.get("/{target}/report")
def report(target: UUID, user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn, user[0])
        row = targets.locked(conn, tenant, target)
        if targets.state(row) != "authorized":
            raise HTTPException(404, "Report unavailable")
        targets.limit(f"monitor-report:{tenant}", 30)
        return {"hostname": row["hostname"], "generated_at": targets.now(),
                "source": "HTTPS availability observations only. No vulnerability assessment.",
                "request": "HEAD / without redirects", "checks": history(conn, target)}
