"""Private, immutable assessment exports. No provider or website requests."""
import json
from datetime import datetime, timezone
from threading import BoundedSemaphore
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Response
from redis import RedisError
from sqlalchemy import text

from app import auth, report_data, report_pdf, scans, targets

router = APIRouter(prefix="/api")
capacity = BoundedSemaphore(2)


def authorize(conn, actor, scan):
    tenant = auth.scope(conn, actor)
    row = scans.get(conn, scan)
    if row["status"] not in ("completed","partial"):
        raise HTTPException(409,"Select a finished assessment")
    targets.require_grant(conn,actor,tenant,row["target_id"],row["hostname"],row["grant_id"])
    return row


@router.post("/scans/{scan}/reports", status_code=201)
def generate(scan: UUID, user=Depends(auth.current)):
    actor = user[0]
    report = uuid4()
    if not capacity.acquire(blocking=False):
        raise HTTPException(503,"Report generator busy")
    try:
        with auth.engine.begin() as conn:
            row = authorize(conn,actor,scan)
            tenant = row["tenant_id"]
            targets.limit(f"report:member:{actor}",10)
            targets.limit(f"report:workspace:{tenant}",30)
            extras = report_data.additions(conn,scan)
        generated = datetime.now(timezone.utc)
        doc = report_data.snapshot(row,extras,report,generated)
        encoded = json.dumps(doc, ensure_ascii=False)
        if len(encoded.encode()) > 1048576:
            raise HTTPException(413,"Report size limit exceeded")
        pdf = report_pdf.render(doc)
        with auth.engine.begin() as conn:
            authorize(conn,actor,scan)
            conn.execute(text("""
                INSERT INTO reports(id,tenant_id,assessment_id,actor,generated_at,document,pdf)
                VALUES(:report,:tenant,:scan,:actor,:generated,CAST(:doc AS jsonb),:pdf)
            """), {"report":report,"tenant":tenant,"scan":scan,"actor":actor,
                   "generated":generated,"doc":encoded,"pdf":pdf})
        return {"id":report}
    except RedisError:
        raise HTTPException(503,"Report limits unavailable") from None
    finally:
        capacity.release()


@router.get("/reports")
def history(user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn,user[0])
        return conn.execute(text("""
            SELECT r.id,r.generated_at,r.assessment_id,a.source,a.ruleset,t.hostname
            FROM reports r JOIN assessments a ON a.id=r.assessment_id
            JOIN targets t ON t.id=a.target_id WHERE r.tenant_id=:tenant
            ORDER BY r.generated_at DESC LIMIT 50
        """), {"tenant":tenant}).mappings().all()


def read(actor, report, pdf=False):
    with auth.engine.begin() as conn:
        tenant = auth.scope(conn,actor)
        column = "pdf" if pdf else "document"
        data = conn.scalar(text(f"SELECT {column} FROM reports WHERE tenant_id=:tenant AND id=:id"),
                           {"tenant":tenant,"id":report})
        if data is None:
            raise HTTPException(404,"Report unavailable")
        return data


@router.get("/reports/{report}")
def preview(report: UUID, user=Depends(auth.current)):
    return read(user[0],report)


@router.get("/reports/{report}/download/{fmt}")
def download(report: UUID, fmt: Literal["pdf","json"], user=Depends(auth.current)):
    pdf = fmt == "pdf"
    data = read(user[0],report,pdf)
    return Response(content=bytes(data) if pdf else json.dumps(data,ensure_ascii=False),
                    media_type="application/pdf" if pdf else "application/json",
                    headers={"Content-Disposition":f'attachment; filename="zerotrace-{report}.{fmt}"',
                             "X-Content-Type-Options":"nosniff",
                             "Content-Security-Policy":"default-src 'none'; sandbox"})
