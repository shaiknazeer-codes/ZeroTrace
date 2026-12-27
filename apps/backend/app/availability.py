"""One bounded HEAD request to an ownership-validated address, without redirects."""
import asyncio
import ssl
from datetime import datetime, timezone
from time import monotonic

import h11


async def measure(host, address):
    started = monotonic()
    result = {"outcome": "inconclusive", "http_status": None,
              "latency_ms": None, "certificate_until": None}
    try:
        async with asyncio.timeout(6):
            reader, writer = await asyncio.open_connection(
                address, 443, ssl=ssl.create_default_context(),
                server_hostname=host, limit=16384)
            try:
                cert = writer.get_extra_info("peercert")
                result["certificate_until"] = datetime.fromtimestamp(
                    ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
                protocol = h11.Connection(h11.CLIENT, max_incomplete_event_size=16384)
                writer.write(protocol.send(h11.Request(method=b"HEAD", target=b"/",
                    headers=[(b"Host", host.encode("ascii")), (b"Connection", b"close")])))
                writer.write(protocol.send(h11.EndOfMessage()))
                await writer.drain()
                remaining = 16384
                while remaining:
                    chunk = await reader.read(min(remaining, 4096))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    protocol.receive_data(chunk)
                    event = protocol.next_event()
                    if event is h11.NEED_DATA:
                        continue
                    if isinstance(event, h11.Response) and 200 <= event.status_code < 600:
                        result.update(outcome="response", http_status=event.status_code,
                                      latency_ms=round((monotonic()-started)*1000))
                    break
            finally:
                writer.transport.abort()
    except TimeoutError:
        result["outcome"] = "timeout"
    except ssl.SSLError:
        result["outcome"] = "tls_error"
    except OSError:
        result["outcome"] = "unreachable"
    except (ValueError, KeyError, TypeError, h11.ProtocolError):
        pass
    return result
