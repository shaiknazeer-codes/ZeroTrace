"""Offline assessment jobs. Live dispatch is unconditionally disabled."""
import json
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import text

from app import auth, declarations, review, targets, weaknesses
from app.worker import queue

router = APIRouter(prefix="/api")
SELECT = """SELECT a.*, t.hostname, COALESCE((
                SELECT jsonb_object_agg(rule,status) FROM (
                    SELECT DISTINCT ON (rule) rule,status FROM remediation_events
                    WHERE assessment_id=a.id ORDER BY rule,id DESC
                ) latest
            ), '{}'::jsonb) AS remediation FROM assessments a
            JOIN targets t ON t.id=a.target_id AND t.tenant_id=a.tenant_id """


def expire(conn):
    conn.execute(text("""
        UPDATE assessments SET status='failed',reason='deadline exceeded',finished_at=clock_timestamp()
        WHERE status IN ('queued','running') AND created_at < clock_timestamp()-interval '2 minutes'
    """))


def get(conn, scan):
    row = conn.execute(text(SELECT + "WHERE a.id=:id"), {"id": scan}).mappings().first()
    if not row:
        raise HTTPException(404, "Assessment unavailable")
    return weaknesses.describe(row)


def stop(conn, scan, status, reason):
    conn.execute(text("""
        UPDATE assessments SET status=:status,reason=:reason,finished_at=clock_timestamp()
        WHERE id=:id AND status IN ('queued','running')
    """), {"id": scan, "status": status, "reason": reason})


def failure(actor, tenant, scan, reason):
    with auth.engine.begin() as conn:
        auth.scope(conn, actor, tenant)
        stop(conn, scan, "failed", reason)


def permitted(conn, actor, tenant, scan, expected):
    auth.scope(conn, actor, tenant)
    expire(conn)
    row = get(conn, scan)
    if row["actor"] != actor or row["status"] != expected:
        return False
    if row["ruleset"] != review.VERSION or row["source"] != "fixture":
        raise ValueError("Unsupported sample")
    targets.require_grant(conn, actor, tenant, row["target_id"], row["hostname"], row["grant_id"])
    return True


@queue.task(name="zerotrace.fixture", soft_time_limit=15, time_limit=20)
def run_fixture(actor_id, tenant_id, scan_id):
    actor, tenant, scan = map(UUID, (actor_id, tenant_id, scan_id))
    try:
        with auth.engine.begin() as conn:
            if not permitted(conn, actor, tenant, scan, "queued"):
                return
            claimed = conn.scalar(text("""
                UPDATE assessments SET status='running',started_at=clock_timestamp()
                WHERE id=:id AND status='queued' RETURNING id
            """), {"id": scan})
            if not claimed:
                return
        # No network transport is available to replay. Check again before publishing.
        checks, coverage = review.replay()
        with auth.engine.begin() as conn:
            if not permitted(conn, actor, tenant, scan, "running"):
                return
            conn.execute(text("""
                UPDATE assessments SET checks=CAST(:checks AS jsonb),coverage=:coverage,
                    status=:status,finished_at=clock_timestamp()
                WHERE id=:id AND status='running'
            """), {"checks": json.dumps(checks), "coverage": coverage, "id": scan,
                   "status": "completed" if coverage == 100 else "partial"})
    except HTTPException:
        failure(actor, tenant, scan, "permission unavailable")
    except Exception:
        failure(actor, tenant, scan, "fixture processing failed")
        raise


@router.post("/targets/{target}/scans")
def live(target: UUID, user=Depends(auth.current)):
    raise HTTPException(403, "Live assessments disabled")


@router.post("/targets/{target}/owner-reviews", status_code=201)
def owner_review(target: UUID, data: declarations.Metadata, user=Depends(auth.current)):
    actor = user[0]
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn, actor)
        row = targets.locked(conn, tenant, target)
        targets.limit(f"owner-review:{tenant}", 10)
        targets.limit(f"owner-review:{target}", 5)
        targets.require_authorization(conn, actor, tenant, target, data.hostname, row["grant_id"])
        checks, coverage = declarations.evaluate(data)
        expire(conn)
        scan = conn.scalar(text("""
            INSERT INTO assessments(tenant_id,target_id,actor,grant_id,ruleset,source)
            VALUES(:tenant,:target,:actor,:grant,:version,'owner')
            ON CONFLICT DO NOTHING RETURNING id
        """), {"tenant": tenant, "target": target, "actor": actor,
               "grant": row["grant_id"], "version": declarations.VERSION})
        if not scan:
            raise HTTPException(409, "Target busy")
        conn.execute(text("""
            UPDATE assessments SET started_at=created_at,finished_at=clock_timestamp(),
                checks=CAST(:checks AS jsonb),coverage=:coverage,status=:status WHERE id=:id
        """), {"checks": json.dumps(checks), "coverage": coverage, "id": scan,
               "status": "completed" if coverage == 100 else "partial"})
        return get(conn, scan)


@router.post("/targets/{target}/simulations", status_code=202)
def simulate(target: UUID, user=Depends(auth.current)):
    actor = user[0]
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn, actor)
        row = targets.locked(conn, tenant, target)
        targets.limit(f"simulation:{tenant}", 5)
        targets.limit(f"simulation:target:{target}", 3)
        targets.require_authorization(conn, actor, tenant, target, row["hostname"], row["grant_id"])
        expire(conn)
        scan = conn.scalar(text("""
            INSERT INTO assessments(tenant_id,target_id,actor,grant_id,ruleset)
            VALUES(:tenant,:target,:actor,:grant,:version)
            ON CONFLICT DO NOTHING RETURNING id
        """), {"tenant": tenant, "target": target, "actor": actor, "grant": row["grant_id"],
               "version": review.VERSION})
        if not scan:
            raise HTTPException(409, "Already queued")
    try:
        run_fixture.apply_async(args=[str(actor), str(tenant), str(scan)], expires=120, retry=False)
    except Exception:
        failure(actor, tenant, scan, "queue unavailable")
        raise HTTPException(503, "Queue unavailable") from None
    return {"id": scan, "source": "fixture"}


@router.get("/scans")
def history(user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        auth.scope(conn, user[0])
        expire(conn)
        rows = conn.execute(text(SELECT + "ORDER BY a.created_at DESC LIMIT 50")).mappings()
        return [weaknesses.describe(row) for row in rows]


@router.get("/scans/{scan}")
@router.get("/scans/{scan}/results")
def results(scan: UUID, user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        auth.scope(conn, user[0])
        expire(conn)
        return get(conn, scan)


@router.post("/scans/{scan}/cancel")
def cancel(scan: UUID, user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        auth.scope(conn, user[0])
        stop(conn, scan, "cancelled", "cancelled by member")
        return get(conn, scan)
