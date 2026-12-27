import socket
import httpx
import pytest
from app import review


def test_budget_redirect_and_sanitization(monkeypatch):
    calls = []

    def redirect(request):
        calls.append((str(request.url), request.method))
        return httpx.Response(302, headers={"Location": "https://elsewhere.invalid/secret",
                                           "Set-Cookie": "secret=secret"})

    monkeypatch.setattr(socket, "getaddrinfo", lambda *args: pytest.fail("DNS attempted"))
    monkeypatch.setattr(socket.socket, "connect", lambda *args: pytest.fail("socket attempted"))
    checks, coverage = review.replay()
    assert coverage == 100 and len(checks) == 9
    assert "discard" not in str(checks)
    monkeypatch.setattr(review, "sample", redirect)
    checks, coverage = review.replay()
    assert calls == [(review.SAMPLE,"GET")]
    assert coverage == 0 and "secret" not in str(checks)
    assert all(r["outcome"] == "inconclusive" for r in checks)


def test_expired_and_missing():
    response = review.sample(httpx.Request("GET",review.SAMPLE))
    response.extensions["tls_sample"]["observed"] = "2026-01-01"
    del response.headers["set-cookie"]
    checks, coverage = review.evaluate(response)
    assert checks[1]["severity"] == "high"
    assert checks[-1]["outcome"] == "inconclusive"
    assert coverage == 67


def test_timeout(monkeypatch):
    ticks = iter([0,3])
    monkeypatch.setattr(review, "monotonic", lambda: next(ticks))
    with pytest.raises(TimeoutError):
        review.replay()
