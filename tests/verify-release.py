"""Read-only production smoke checks. Always target the disposable project."""
import http.client
import json
import subprocess

compose = ["docker","compose","-p","zerotrace-smoke","--env-file",
           ".secrets/release-test/settings","-f","compose.production.yaml"]


def read(*args):
    return subprocess.check_output([*compose,*args],text=True).strip()


for service in ("db","redis","worker","monitor","api","web","retention"):
    ident = read("ps","-q",service)
    assert ident, service
    # Only extract the reviewed fields. Never dump docker inspect or full environments.
    def inspect(fmt):
        return subprocess.check_output(["docker","inspect","--format",fmt,ident],text=True).strip()
    bindings = json.loads(inspect("{{json .HostConfig.PortBindings}}")) or {}
    if service=="web":
        assert bindings == {"3000/tcp":[{"HostIp":"127.0.0.1","HostPort":"3418"}]}
    else:
        assert not bindings, service
    if service not in ("retention",):
        assert inspect("{{.State.Health.Status}}")=="healthy",service
    if service in ("api","worker","monitor","retention","web"):
        assert inspect("{{.HostConfig.ReadonlyRootfs}}")=="true",service
        assert inspect("{{.Config.User}}") not in ("","root","0")
    if service in ("db","redis","worker","retention"):
        assert list(json.loads(inspect("{{json .NetworkSettings.Networks}}")))==["zerotrace-smoke_data"]
assert subprocess.check_output(["docker","network","inspect","zerotrace-smoke_data",
    "--format","{{.Internal}}"],text=True).strip()=="true"
assert read("exec","-T","db","psql","-U","postgres","-d","zerotrace","-Atc",
            "SELECT version_num FROM alembic_version")=="012"
assert "NOAUTH" in read("exec","-T","redis","redis-cli","ping")
assert "Retention completed" in read("logs","--no-log-prefix","retention")


def request(method,host="release.invalid",**headers):
    conn = http.client.HTTPConnection("127.0.0.1",3418,timeout=10)
    conn.request(method,"/login",headers={"Host":host,**headers})
    response=conn.getresponse()
    response.read()
    conn.close()
    return response


r=request("GET")
assert r.status==200, r.status
assert "nonce-" in r.getheader("Content-Security-Policy","")
assert r.getheader("Strict-Transport-Security")
assert request("GET","wrong.invalid").status==403
assert request("POST").status==403
assert request("POST",Origin="https://other.invalid").status==403
print("Release containers, ports, private network, Redis authentication, retention, revision, CSP, HSTS, Host and CSRF checks passed")
