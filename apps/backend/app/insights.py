"""Tenant-scoped supplemental records with no write path to checks."""
import json
from typing import Literal
from uuid import UUID

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from redis import RedisError
from sqlalchemy import text

from app import report_guidance, advisories, assistant, auth, scans, targets, outbound

router = APIRouter(prefix="/api/scans")


class Request(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    kind: Literal["summary","explanation","dependencies"]
    slot: int = Field(default=0, ge=0, le=200)
    question: Literal["priority","impact","fix","verify","beginner","checklist"] | None = None
    consent: bool = False


def authorize(conn, actor, scan, request):
    if request.question:
        expected = "summary" if request.question in ("priority","checklist") else "explanation"
        if not request.consent or request.kind != expected:
            raise HTTPException(422, "Choose a question and confirm consent")
    tenant = auth.scope(conn, actor)
    row = scans.get(conn, scan)
    if row["status"] not in ("completed","partial") or not row["checks"]:
        raise HTTPException(409, "Review unavailable")
    targets.require_grant(conn, actor, tenant, row["target_id"], row["hostname"], row["grant_id"])
    inventory = row["source"] == "import" and row["ruleset"].startswith("cyclonedx-")
    if inventory != (request.kind == "dependencies"):
        raise HTTPException(422, "Wrong review type")
    if request.kind == "explanation":
        if (not 1 <= request.slot <= len(row["checks"]) or
                row["checks"][request.slot-1]["outcome"] != "observed"):
            raise HTTPException(422,"Select an observation")
    elif request.slot:
        raise HTTPException(422,"Unexpected selection")
    if request.question == "checklist" and not assistant.evidence(row,0,"checklist"):
        raise HTTPException(409,"No pending findings")
    return row


class Draft(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    slot: int = Field(ge=1, le=200)


@router.post("/{scan}/github-draft")
def github_draft(scan: UUID, request: Draft, user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        row = authorize(conn,user[0],scan,Request(kind="explanation",slot=request.slot))
        if row["source"] not in ("owner","import"):
            raise HTTPException(422,"Synthetic evidence cannot be exported")
        targets.limit(f"github:user:{user[0]}",60)
        c = row["checks"][request.slot-1]
        label = c["label"]
        if row["source"]=="import" and " ".join(label.lower().split()) not in report_guidance.ALIASES:
            label = "Review reported security issue"
        guide = (report_guidance.imported_weakness(c["category"]) if c.get("category")
                 else report_guidance.explain(row["source"],c["rule"],label))
        origin = "Imported report" if row["source"]=="import" else "Owner supplied"
        return {"title":f'[Security] {guide["title"]}',
                "body":"\n".join([f'{origin} · E{request.slot} · {c["severity"]} · Not independently verified',
                                "",guide["issue"],guide["impact"],"","## Remediation",
                                *["- [ ] "+s for s in guide["fix_steps"]],"","## Verification",guide["verification"]])}


@router.get("/{scan}/insights")
def history(scan: UUID, user=Depends(auth.current)):
    with auth.engine.begin() as conn:
        auth.scope(conn,user[0])
        scans.get(conn,scan)
        return conn.execute(text("""
            SELECT DISTINCT ON (kind,slot) kind,slot,provider,revision,created_at,result
            FROM enrichments WHERE assessment_id=:id ORDER BY kind,slot,id DESC
        """), {"id":scan}).mappings().all()


@router.post("/{scan}/insights", status_code=201)
def generate(scan: UUID, request: Request, user=Depends(auth.current)):
    actor = user[0]
    with auth.engine.begin() as conn:
        row = authorize(conn, actor, scan, request)
    osv = request.kind == "dependencies"
    family = "osv" if osv else "llm"
    try:
        targets.limit(f"{family}:user:{actor}", 5 if osv else 15)
        targets.limit(f"{family}:tenant:{row['tenant_id']}", 10 if osv else 30)
        if osv:
            provider, revision = "OSV", advisories.REVISION
            result = advisories.query(row["checks"])
        else:
            provider, result = assistant.explain(row, request.slot, request.question)
            revision = assistant.REVISION
    except HTTPException:
        raise
    except outbound.ProviderFailure as exc:
        raise HTTPException(503, "Provider unavailable", headers={"X-Review-Error":exc.args[0]}) from None
    except (httpx.TimeoutException, TimeoutError):
        raise HTTPException(503, "Provider timeout", headers={"X-Review-Error":"timeout"}) from None
    except httpx.HTTPError:
        raise HTTPException(503, "Provider connection failed", headers={"X-Review-Error":"network"}) from None
    except RedisError:
        raise HTTPException(503, "Limits unavailable", headers={"X-Review-Error":"limits"}) from None
    except (RecursionError, ValueError, TypeError,
            IndexError, AttributeError, KeyError, OverflowError):
        raise HTTPException(503,"Invalid provider response", headers={"X-Review-Error":"output"}) from None

    with auth.engine.begin() as conn:
        authorize(conn,actor,scan,request)
        if request.question:
            # A conversational answer must not replace the saved report guidance.
            return {"provider":provider, "question":request.question, "result":result}
        return conn.execute(text("""
            INSERT INTO enrichments(tenant_id,assessment_id,actor,kind,slot,provider,revision,result)
            VALUES(:tenant,:scan,:actor,:kind,:slot,:provider,:revision,CAST(:result AS jsonb))
            RETURNING kind,slot,provider,revision,created_at,result
        """), {"tenant":row["tenant_id"],"scan":scan,"actor":actor,"kind":request.kind,
               "slot":request.slot,"provider":provider,"revision":revision,
               "result":json.dumps(result)}).mappings().one()
