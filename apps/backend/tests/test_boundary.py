import pytest
from fastapi.testclient import TestClient
from redis import ConnectionError
from app import auth, assistant
from app.main import app
from fastapi import HTTPException

client = TestClient(app)


def test_hosted_gateway(monkeypatch):
    from app import config
    monkeypatch.setattr(config, "RAILWAY", True)
    key = "a"*64
    monkeypatch.setenv("ZT_GATEWAY", key)
    assert client.get("/health/live").status_code == 200
    assert client.get("/api/me").status_code == 403
    assert client.get("/api/me", headers={"x-zt-gateway":"wrong"}).status_code == 403
    assert client.get("/api/me", headers=[("x-zt-gateway",key)]*2).status_code == 403
    assert client.get("/api/me", headers={"x-zt-gateway":key}).status_code == 401


@pytest.mark.parametrize("headers", [{"Origin":"https://fixture.invalid"},{"Cookie":"zt=x"},
                                    {"Sec-Fetch-Site":"cross-site"}])
def test_browser_api_denied(headers):
    assert client.post("/api/logout",headers=headers).status_code == 403


def test_input_limits():
    path = "/api/login"
    headers = {"Content-Type":"application/json"}
    assert client.post(path,content=b"x"*16385,headers=headers).status_code==413
    assert client.post(path,content=b'{"email":"a","email":"b"}',headers=headers).status_code==422
    assert client.post(path,content=b"form").status_code==415
    assert client.post(path,content=b"{}",headers={"Content-Encoding":"gzip"}).status_code==415
    assert client.get("/api/me",headers=[("Authorization","a"),("Authorization","b")]).status_code==400


def test_auth_throttling(monkeypatch):
    data={"email":"test@fixture.invalid","password":"sensitive"}
    monkeypatch.setattr(auth.sessions,"eval",lambda *args:13)
    assert client.post("/api/login",json=data).status_code==429
    def fail(*args):
        raise ConnectionError("sensitive")
    monkeypatch.setattr(auth.sessions,"eval",fail)
    response=client.post("/api/register",json=data)
    assert response.status_code==503 and "sensitive" not in response.text


def test_provider_policy(monkeypatch):
    monkeypatch.setenv("LLM_ENABLED","true")
    monkeypatch.setenv("LLM_API_KEY","mock")
    monkeypatch.setenv("LLM_ENDPOINT","https://elsewhere.invalid/chat")
    with pytest.raises(HTTPException):
        assistant.configuration()
    monkeypatch.setenv("SUPABASE_URL","https://elsewhere.invalid")
    with pytest.raises(HTTPException):
        auth.provider("user")
