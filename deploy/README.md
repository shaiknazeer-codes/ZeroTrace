# Single-host release runbook

## Hosted trial alternative

The hosted setup uses Vercel (`apps/web`), Neon PostgreSQL 17, and three Railway services.
Deploy `deploy/railway-cache` as private `cache`. Deploy `apps/backend` as `api` and
`worker` using `RAILWAY_DOCKERFILE_PATH=Dockerfile.prod` and `ZT_PRODUCTION=true`.
Only the API receives a Railway HTTPS domain. Use a random 64-character lowercase hex
`REDIS_PASSWORD` across all three. Set `ZT_DB_HOST` to the direct Neon hostname and a
separate hex `APP_PASSWORD` on API and worker. Run `deploy/neon-init.py` in a release
image with the direct owner URI and app password on separate lines of private stdin.
The owner credential must never be installed on a service. Verify database backups and
restore before accepting sensitive data.

Set `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY` and an independent random hex
`ZT_GATEWAY` on the API. Store the same gateway value as a sensitive production
variable in Vercel along with `ZT_API_ORIGIN` (HTTPS Railway origin without trailing slash).
Set the canonical host in vercel.json and configure the Supabase Site URL and redirect
allowlist for its login page. Enable `ZT_ENABLE_ACCOUNTS=true` only in production after
checking readiness. Remove that flag and redeploy to return to tour mode.

The trial excludes live monitoring, AI and OSV. Redis is ephemeral. Restarting it
can invalidate sessions, queued jobs, rate counters and recurring reviews. Celery Beat
runs in the single worker and schedules daily cleanup. Sleep or exhausted credits can
delay jobs and retention. Check usage and test confirmation emails before wider use.

## Docker Compose deployment

Use a private Linux host with current Docker Engine, BuildKit, Compose v2, enough memory for the builds, monitored free space, an encrypted filesystem and a tested backup restore path. All commands below are for the repository root. No hosted deployment or DNS change is part of this release.

## Prepare a private environment

1. Use a fresh release project and volume. Never point this stack at an unbacked development volume. Create a private directory outside the repository, for example /etc/zerotrace, accessible to the deployer and Docker only. Copy [settings.example](settings.example) there as settings. Set PUBLIC_ORIGIN to the exact lowercase HTTPS origin, including a nonstandard port if used and no trailing slash. WEB_PORT is a separate host loopback port. Set SUPABASE_URL to the HTTPS project root at your-project.supabase.co. Leave optional providers off initially. Shell variables override the settings file, so start with a clean deployment environment.
2. Create ZT_SECRET_DIR in that private directory. Provision five individual UTF-8 text files with a secret manager. Never print their contents. Use independent 32–128 character random values from letters, digits, underscore and hyphen for postgres_password, app_password and redis_password. For example, generate 32 random bytes encoded in hex. The supabase file holds the project's sb_publishable_ key. Never use a service role. The llm file must exist and may be empty while AI is off. Use a new, scoped key if enabling AI. A previously exposed key must be revoked first.
3. Protect the parent directory (0700). Grant read access only to the numeric container identities needing each mounted file. File-based Compose secrets are bind mounts, so verify ownership and access on the host. API and worker use UID 10001. The Redis and PostgreSQL image users also need their respective files. PostgreSQL reads app_password during initialization. Secrets are private input files, not part of the images. The database role passwords initialize once per volume. Rotate the database roles and matching mounted files together during a maintenance window. Never use dev placeholders.
4. In Supabase enable email confirmation, set password policy to at least eight characters, restrict redirect URLs to the approved HTTPS site and set the site URL to the login page. Use a dedicated project with monitored mail delivery. Keep LLM_ALLOWED_HOST equal to the exact trusted hostname of the endpoint. Review disclosures and provider retention before enabling any optional services.

## Build and start locally on the release host

Use a trusted checkout. The production file is standalone. Do not merge it with the development file.

```sh
release() {
  docker compose -p zerotrace-release --env-file /etc/zerotrace/settings -f compose.production.yaml "$@"
}
release config --quiet
release build migrate
release build web
release up -d --no-build --wait --wait-timeout 150
release ps -a
release exec -T db psql -U postgres -d zerotrace -Atc 'SELECT version_num FROM alembic_version'
release logs --tail 10 retention
```

The one-shot migration should exit successfully at revision 012. File ownership checks require API egress to public HTTPS destinations on port 443. Block private, metadata and infrastructure routes independently at the network boundary. Build the migration image first because the API, worker and cleanup service use that same image. Use the default locked dependency stage. Do not supply alternate build arguments on release hosts. Record the image digests and source revision before a rollout. The stack deliberately publishes only 127.0.0.1:WEB_PORT. Health checks cover PostgreSQL, authenticated Redis, schema/Redis readiness, Celery ping and web rendering. An unhealthy container is a monitoring signal. Configure alarms and investigate failures before restarting.

## HTTPS and network boundary

The compose file does not provision TLS, certificates, a public proxy or a domain. Obtain explicit approval before exposing an origin. Deploy a host TLS terminator in front of the loopback web port only. Reject unknown hosts. Redirect plain HTTP to HTTPS before application traffic. Preserve the canonical Host and browser Origin, strip untrusted forwarded headers, set trusted forwarding values at the edge and do not cache responses with cookies or authenticated content. Set a 320 KiB request limit, short request timeouts and per-client rate limits for login and general traffic. Never route /api directly to FastAPI. Do not log query strings, headers, credentials, request bodies, document data or screenshots.

PostgreSQL, Redis, retention and Celery share only the internal data network. The API additionally reaches the web tier and approved outbound providers. Restrict egress at the host to configured resolvers, Supabase and specifically enabled provider domains. Compose network separation alone cannot enforce a hostname allowlist. No container needs Docker socket access. Keep ports 5432, 6379 and 8000 closed. Require a private staging check of cookies, CSRF rejection, report access, session expiry, tenant isolation and revocation with separate authorized accounts before any public use.

## Maintenance and recovery

- The daily retention process runs at startup and every 24 hours. It invokes a no-argument database routine with fixed cutoffs and limited batches. Check its aggregate completion logs and alert on no success for 26 hours. Run a one-shot pass with `release run --rm --no-deps retention python -m app.retention` only when authorized to purge expired rows. Repeated batches may be needed after prolonged downtime.
- Arrange encrypted off-host PostgreSQL backups with independent credentials, aligned retention and recurring restore drills. Never commit dumps. Redis intentionally has no persistence. Restarting it ends sessions and can lose queued simulations and rate counters. Expired queued records are reconciled on subsequent history access.
- Before upgrading, save a verified backup, record the current database revision and retain the previous release images. For a rollback, stop incoming traffic, stop the release services without deleting volumes and restore the compatible backup into an isolated replacement database. Validate it with the previous images before cutover. Schema downgrade is not a recovery plan for deleted data.
- If storage becomes read-only, stop new writes, preserve volumes, check host and Docker disk capacity and investigate the storage layer. Never prune volumes to recover a running database. After recovery verify migrations, readiness and the application workflows.
- This deployment is single-host. High availability, off-site backups, certificate renewal, alerting, host hardening and formal independent security review remain operator responsibilities.

## Availability collector

Keep MONITOR_HOST empty until deployment network controls have been verified. The monitor service consumes only the availability queue, has no published port and receives no AI or Supabase credentials. It shares the database and Redis network and has a separate outbound path from the offline worker. Compose itself does not enforce an outbound destination firewall. Enforce DNS through trusted resolvers and restrict outbound traffic at the host or network boundary to the required services and approved public HTTPS destinations. Deny metadata, private and infrastructure routes including public-facing management endpoints. Set the exact hostname in the private deployment settings and recreate api and monitor. Consent and a current ownership grant remain required. To disable monitoring stop pending checks, clear MONITOR_HOST and recreate both services. See the main README for sampling and retention limits.

Run exactly one embedded Celery Beat scheduler on the private worker. The local schedule file in /tmp is disposable. Member opt-ins live in Redis and review snapshots live in PostgreSQL. Monitor the worker heartbeat and overdue review times. Redis loss requires users to re-enable schedules.
