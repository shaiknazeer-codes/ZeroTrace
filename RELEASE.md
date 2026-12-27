# ZeroTrace Phase 8 release checklist

Local verification completed on 2026-12-27. Public deployment remains on hold.

## Verified locally

- [x] All 57 backend and 7 frontend tests passed. Starlette emitted one HTTPX TestClient deprecation warning.
- [x] PostgreSQL tenant isolation and retention checks passed in rolled-back transactions. Celery responded to ping.
- [x] Built production backend and standalone Next.js images with locked dependencies.
- [x] Verified loopback-only web exposure, private networking, Redis authentication, non-root read-only application containers, health checks, migration 009 and retention startup.
- [x] Checked CSP, HSTS, Host validation and CSRF handling in the isolated production configuration.
- [x] Ran a signed-in Chrome walkthrough with real application services and synthetic accounts. Supabase, DNS, AI and OSV responses came from isolated test fixtures. Registration, login, HTTP-only cookies, dashboard, ownership verification, authorization, queued simulation, report and CycloneDX imports, enrichment, PDF and JSON exports and mobile layout passed. Revocation blocked access with HTTP 404 and logout produced HTTP 401 on a protected request.
- [x] The approved live Supabase Auth settings request returned HTTP 200. Email and signup were enabled with automatic confirmation disabled. No real account was created.
- [x] Checked the example environment file after removing an exposed provider key. Stopped disposable stacks and confirmed all five development services healthy.

## Before public release

- [ ] Revoke the OpenAI key previously present in the example file and review provider usage. Removal cannot invalidate a key.
- [ ] Run the hosted CI workflow and review dependency and image provenance, digests and vulnerability reports.
- [ ] Provision fresh deployment secrets, configure TLS and the trusted reverse proxy, then repeat the [deployment checks](deploy/README.md) in staging.
- [ ] Verify sign-in, email confirmation and logout with an authorized staging account. No real credentials were available for this run.
- [ ] Keep optional AI and advisory integrations disabled until approved for the intended data and cost. Test enabled providers with consent before use.
- [ ] Verify monitoring, retention scheduling, encrypted offsite backups and a restore drill.
- [ ] Obtain explicit public deployment approval.

Live automated website scanning is disabled and unimplemented. Simulations, owner evidence and imported results retain their provenance. AI explanations do not establish verified findings. See the [README](README.md) for reproduction and screenshot instructions.
