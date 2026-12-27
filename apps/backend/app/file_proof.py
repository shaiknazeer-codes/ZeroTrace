"""One fixed HTTPS ownership challenge. Never return remote content."""
import asyncio
import re
import ssl

import h11
from fastapi import HTTPException

from app.destination import public_addresses

PATH = b"/.well-known/zerotrace-verification.txt"


async def fetch(host, address):
    async with asyncio.timeout(6):
        reader, writer = await asyncio.open_connection(
            address, 443, ssl=ssl.create_default_context(), server_hostname=host,
            limit=16384)
        try:
            protocol = h11.Connection(h11.CLIENT)
            writer.write(protocol.send(h11.Request(
                method=b"GET", target=PATH,
                headers=[(b"Host", host.encode("ascii")), (b"Connection", b"close"),
                         (b"Accept-Encoding", b"identity"), (b"Cache-Control", b"no-cache")])))
            writer.write(protocol.send(h11.EndOfMessage()))
            await writer.drain()
            body = bytearray()
            budget = 16384
            while budget:
                event = protocol.next_event()
                if event is h11.NEED_DATA:
                    chunk = await reader.read(min(4096, budget))
                    budget -= len(chunk)
                    protocol.receive_data(chunk)
                elif isinstance(event, h11.Response):
                    if event.status_code != 200 or b"content-encoding" in dict(event.headers):
                        break
                elif isinstance(event, h11.Data):
                    body.extend(event.data)
                    if len(body) > 128:
                        break
                elif isinstance(event, h11.EndOfMessage):
                    return bytes(body)
                else:
                    break
            return b""
        finally:
            writer.transport.abort()


def verify_file(host, challenge):
    if not re.fullmatch(r"zerotrace-verification=[A-Za-z0-9_-]{43}", challenge):
        raise HTTPException(409, "Replace expired challenge")
    addresses = public_addresses(host)
    try:
        content = asyncio.run(fetch(host, addresses[0]))
    except (OSError, h11.ProtocolError, ValueError):
        raise HTTPException(503, "Ownership file unavailable") from None
    expected = challenge.encode("ascii")
    if content not in (expected, expected + b"\n", expected + b"\r\n"):
        raise HTTPException(409, "Ownership file missing or incorrect")
    return addresses
