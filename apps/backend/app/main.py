from app.config import redis_url

from fastapi import FastAPI
from fastapi.responses import JSONResponse
from redis import Redis, RedisError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.db import engine
from app.auth import router
from app.targets import router as targets
from app.scans import router as scans
from app.imports import router as imports
from app.insights import router as insights
from app.reports import router as reports
from app.monitor import router as monitor
from app.automation import router as automation
from app.security import router as security
from app.boundary import RequestBoundary
from fastapi.exceptions import RequestValidationError

app = FastAPI(title="ZeroTrace", docs_url=None, redoc_url=None, openapi_url=None)
cache = Redis.from_url(redis_url(), socket_connect_timeout=2, socket_timeout=2)
app.add_middleware(RequestBoundary)
app.include_router(router)
app.include_router(scans)
app.include_router(insights)
app.include_router(reports)
app.include_router(imports)
app.include_router(targets)
app.include_router(monitor)
app.include_router(automation)
app.include_router(security)


@app.exception_handler(RequestValidationError)
async def invalid_request(request, exc):
    return JSONResponse({"detail": "Invalid request"}, status_code=422)


@app.exception_handler(RedisError)
@app.exception_handler(SQLAlchemyError)
async def unavailable(request, exc):
    return JSONResponse({"detail":"Service unavailable"}, status_code=503)


@app.middleware("http")
async def private_responses(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.get("/health/live")
def live():
    return {"status": "alive"}


@app.get("/health/ready")
def ready():
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT id FROM tenants LIMIT 0"))
            if not conn.scalar(text("SELECT row_security_active('reports') AND row_security_active('monitor_checks') AND row_security_active('evidence_reviews') AND to_regprocedure('zt_cleanup()') IS NOT NULL")):
                return JSONResponse({"status":"unavailable"},status_code=503)
        cache.ping()
    except (SQLAlchemyError, RedisError):
        return JSONResponse({"status": "unavailable"}, status_code=503)
    return {"status": "ready"}
