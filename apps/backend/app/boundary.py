"""Bound request bodies before FastAPI parses JSON, including chunked requests."""
import asyncio
import json
import hmac
from app import config

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.requests import Request

from app.imports import unique, reject


class RequestBoundary:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        async def deny(status):
            response = JSONResponse({"detail":"Request rejected"},status_code=status,
                                    headers={"Cache-Control":"no-store"})
            await response(scope,receive,send)

        headers = Headers(scope=scope)
        if config.RAILWAY and scope["path"] not in ("/health/live", "/health/ready"):
            keys = headers.getlist("x-zt-gateway")
            if len(keys) != 1 or not hmac.compare_digest(
                keys[0].encode(), config.password("ZT_GATEWAY").encode()
            ):
                return await deny(403)
        if len(headers.getlist("authorization")) > 1:
            return await deny(400)
        if scope["method"] in ("HEAD","GET"):
            return await self.app(scope, receive, send)
        if "origin" in headers or "cookie" in headers or "sec-fetch-site" in headers:
            return await deny(403)
        if headers.get("content-encoding","identity").lower() != "identity":
            return await deny(415)
        limit = 262144 if scope["path"].endswith("/imports") else 16384
        data = bytearray()
        try:
            async with asyncio.timeout(10):
                async for part in Request(scope,receive).stream():
                    if len(data)+len(part)>limit:
                        return await deny(413)
                    data.extend(part)
        except TimeoutError:
            return await deny(408)
        if data:
            if headers.get("content-type","").split(";")[0].strip().lower() != "application/json":
                return await deny(415)
            try:
                value = json.loads(data.decode("utf-8"), object_pairs_hook=unique,parse_constant=reject)
                if not isinstance(value,dict):
                    return await deny(422)
                json.dumps(value,allow_nan=False,ensure_ascii=False).encode()
            except (ValueError,RecursionError,OverflowError):
                return await deny(422)
        consumed = False

        async def bounded_receive():
            nonlocal consumed
            if consumed:
                return await receive()
            consumed = True
            return {"type":"http.request","body":bytes(data),"more_body":False}

        await self.app(scope,bounded_receive,send)
