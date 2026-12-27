"""Mounted only by tests/browser/compose.yaml outside both Docker build contexts."""
import json
import os
from uuid import uuid4

import httpx

assert os.environ["SUPABASE_URL"] == "https://local-fixture.supabase.co"
assert "isolated_app@" in os.environ["DATABASE_URL"]
from app.main import app
from app import destination, targets

challenge = targets.challenge()
targets.challenge = lambda: challenge


def lookup(name,kind):
    if name == "_zerotrace.site.fixture.org" and kind == "TXT":
        return [challenge.encode()]
    return ["8.8.8.8"] if kind == "A" and name == "site.fixture.org" else []


destination.lookup = lookup
users = {}
tokens = {}


def transport(self, request):
    host,path = request.url.host,request.url.path
    data = json.loads(request.content or b"{}")
    if host == "local-fixture.supabase.co":
        email = data.get("email","")
        token = request.headers.get("authorization","").removeprefix("Bearer ")
        if path.endswith("/signup") and email.endswith("@fixture.invalid"):
            users[email] = (str(uuid4()),data["password"])
            return httpx.Response(200,json={})
        if path.endswith("/token") and email in users and users[email][1] == data["password"]:
            key = str(uuid4())
            tokens[key] = email
            return httpx.Response(200,json={"access_token":key,"expires_in":600})
        if path.endswith("/user") and token in tokens:
            email=tokens[token]
            return httpx.Response(200,json={"id":users[email][0],"email":email,"email_confirmed_at":"fixture"})
        if path.endswith("/logout"):
            tokens.pop(token,None)
            return httpx.Response(204)
        return httpx.Response(401)
    if host=="model.invalid":
        if data["messages"][0]["content"].startswith("Explain this observation"):
            return httpx.Response(429,json={"error":{"code":"insufficient_quota","message":"hidden-private-value"}})
        note={"text":"Review this sample policy with the website owner.","refs":["E1"]}
        answer={"explanation":note,"remediation":[note],"hypotheses":[]}
        return httpx.Response(200,json={"choices":[{"finish_reason":"stop","message":{"content":json.dumps(answer)}}]})
    if host=="api.osv.dev" and path=="/v1/querybatch":
        return httpx.Response(200,json={"results":[{} for _ in data["queries"]]})
    raise RuntimeError("Unexpected external request")


httpx.HTTPTransport.handle_request = transport
