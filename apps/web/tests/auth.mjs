import test from "node:test";
import assert from "node:assert/strict";

test("same-origin server actions and nonce policy", async () => {
  const url="http://127.0.0.1:3000/login";
  for (const headers of [{},{origin:"null"},{origin:"https://other.invalid"}]) {
    assert.equal((await fetch(url,{method:"POST",headers})).status,403);
  }
  const first=await fetch(url);
  const csp=first.headers.get("content-security-policy");
  assert.match(csp,/nonce-/);
  assert.match(csp,/frame-ancestors 'none'/);
  assert.notEqual(csp,(await fetch(url)).headers.get("content-security-policy"));
  assert.equal(first.headers.get("referrer-policy"),"no-referrer");
});

test("sign-in and registration forms", async () => {
  for (const path of ["/login", "/login?mode=register"]) {
    const html = await (await fetch("http://127.0.0.1:3000"+path)).text();
    assert.match(html, /type="password"/);
    assert.match(html, /aria-label="Show password"/);
    if(path.includes("register")) assert.match(html, /minLength="15"/i);
    assert.match(html, /type="email"/);
  }
});

test("dashboard pages reject missing and forged cookies", async () => {
  for (const path of ["/dashboard", "/dashboard/activity", "/dashboard/targets", "/dashboard/assessments", "/dashboard/dependencies", "/dashboard/insights", "/dashboard/reports"]) {
    for (const cookie of ["", "zt=forged; __Host-zt=forged"]) {
      const res = await fetch("http://127.0.0.1:3000"+path, {redirect:"manual",headers:{cookie}});
      assert.equal(res.status,307);
      assert.match(res.headers.get("location"), /\/login/);
    }
  }
});

test("private report downloads reject missing and forged sessions", async () => {
  for (const fmt of ["pdf","json"]) {
    for (const cookie of ["","zt=forged; __Host-zt=forged"]) {
      const res = await fetch("http://127.0.0.1:3000/reports/00000000-0000-4000-a000-000000000001/"+fmt,{headers:{cookie}});
      assert.equal(res.status,401);
      assert.match(res.headers.get("cache-control"),/no-store/);
    }
  }
});
