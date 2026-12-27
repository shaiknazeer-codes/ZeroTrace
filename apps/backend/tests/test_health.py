from fastapi.testclient import TestClient
from redis import ConnectionError

from app.main import app, cache

client = TestClient(app)


def test_health():
    assert client.get("/health/live").json() == {"status": "alive"}
    assert client.get("/health/ready").json() == {"status": "ready"}
    assert client.post("/scans").status_code == 404


def test_dependency_failure(monkeypatch):
    def unavailable():
        raise ConnectionError("sensitive detail")

    monkeypatch.setattr(cache, "ping", unavailable)
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json() == {"status": "unavailable"}
