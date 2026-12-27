import asyncio
import ssl
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi import HTTPException

from app import destination, file_proof

HOST = "app.fixture.org"
TOKEN = "zerotrace-verification=" + "a" * 43


@pytest.mark.parametrize("status,body,expected", [
    (200, TOKEN, 200), (200, TOKEN + "\n", 200), (302, TOKEN, 409),
    (404, TOKEN, 409), (200, TOKEN + " extra", 409), (200, "x"*200, 409),
    (200, "x"*20000, 409),
])
def test_fixed_get(monkeypatch, status, body, expected):
    monkeypatch.setattr(destination, "lookup", lambda h, k: ["8.8.8.8"] if k == "A" else [])
    writer = Mock(drain=AsyncMock())

    async def connect(ip, port, **kwargs):
        assert (ip, port) == ("8.8.8.8", 443)
        assert kwargs["server_hostname"] == HOST
        assert kwargs["ssl"].check_hostname and kwargs["ssl"].verify_mode == ssl.CERT_REQUIRED
        reader = asyncio.StreamReader()
        reader.feed_data(f"HTTP/1.1 {status} OK\r\nContent-Length: {len(body)}\r\nLocation: https://elsewhere.invalid/\r\n\r\n{body}".encode())
        reader.feed_eof()
        return reader, writer

    monkeypatch.setattr(asyncio, "open_connection", connect)
    if expected == 200:
        assert file_proof.verify_file(HOST, TOKEN) == ("8.8.8.8",)
    else:
        with pytest.raises(HTTPException) as error:
            file_proof.verify_file(HOST, TOKEN)
        assert error.value.status_code == expected
    request = b"".join(c.args[0] for c in writer.write.call_args_list)
    assert request.startswith(b"GET /.well-known/zerotrace-verification.txt HTTP/1.1\r\nHost: app.fixture.org\r\n")
    assert TOKEN.encode() not in request
    writer.transport.abort.assert_called_once()


def test_mixed_destinations(monkeypatch):
    monkeypatch.setattr(destination, "lookup", lambda h, k: ["8.8.8.8"] if k == "A" else ["::1"])
    monkeypatch.setattr(asyncio, "open_connection", lambda *a, **kw: pytest.fail("unexpected connection"))
    with pytest.raises(HTTPException) as error:
        file_proof.verify_file(HOST, TOKEN)
    assert error.value.status_code == 422


@pytest.mark.parametrize("failure", [TimeoutError, ssl.SSLError])
def test_transport_failure(monkeypatch, failure):
    monkeypatch.setattr(destination, "lookup", lambda h, k: ["8.8.8.8"] if k == "A" else [])
    monkeypatch.setattr(asyncio, "open_connection", AsyncMock(side_effect=failure))
    with pytest.raises(HTTPException) as error:
        file_proof.verify_file(HOST, TOKEN)
    assert error.value.status_code == 503


def test_dns64_mirrors_are_never_used(monkeypatch):
    answers = {"A": ["8.8.8.8", "1.1.1.1"], "AAAA": ["64:ff9b::101:101", "64:ff9b::808:808"]}
    monkeypatch.setattr(destination, "lookup", lambda h, k: answers[k])
    assert destination.public_addresses(HOST) == tuple(answers["A"])


@pytest.mark.parametrize("native,translated", [
    ([], "64:ff9b::808:808"),
    (["8.8.8.8"], "64:ff9b::101:101"),
    (["8.8.8.8"], "64:ff9b::a9fe:a9fe"),
    (["127.0.0.1"], "64:ff9b::7f00:1"),
    (["8.8.8.8"], "64:ff9b:1::808:808"),
])
def test_unsafe_translation_rejected(monkeypatch, native, translated):
    monkeypatch.setattr(destination, "lookup", lambda h, k: native if k=="A" else [translated])
    with pytest.raises(HTTPException) as error:
        destination.public_addresses(HOST)
    assert error.value.status_code == 422
