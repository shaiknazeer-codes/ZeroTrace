import asyncio
import ssl
from unittest.mock import AsyncMock, Mock

import pytest

from app.availability import measure


def test_head_no_redirect(monkeypatch):
    writer = Mock(drain=AsyncMock())
    writer.get_extra_info.return_value = {"notAfter": "Jun  1 12:00:00 2030 GMT"}

    async def connect(address, port, **kw):
        assert address == "8.8.8.8" and port == 443
        assert kw["ssl"].verify_mode == ssl.CERT_REQUIRED and kw["ssl"].check_hostname
        assert kw["server_hostname"] == "app.fixture.org"
        reader = asyncio.StreamReader()
        reader.feed_data(b"HTTP/1.1 302 Found\r\nLocation: https://other.invalid\r\nSet-Cookie: private\r\n\r\n")
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", connect)
    result = asyncio.run(measure("app.fixture.org", "8.8.8.8"))
    assert result["http_status"] == 302 and result["certificate_until"].year == 2030
    assert result["latency_ms"] >= 0 and "private" not in str(result)
    wire = b"".join(c.args[0] for c in writer.write.call_args_list)
    assert wire == b"HEAD / HTTP/1.1\r\nHost: app.fixture.org\r\nConnection: close\r\n\r\n"
    writer.transport.abort.assert_called_once()


@pytest.mark.parametrize("error,expected", [(TimeoutError, "timeout"), (ssl.SSLError, "tls_error"),
                                            (ConnectionRefusedError, "unreachable")])
def test_failed_measurement(monkeypatch, error, expected):
    monkeypatch.setattr(asyncio, "open_connection", AsyncMock(side_effect=error))
    result = asyncio.run(measure("app.fixture.org", "8.8.8.8"))
    assert result["outcome"] == expected
    assert result["http_status"] is result["certificate_until"] is result["latency_ms"] is None
