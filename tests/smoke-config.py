"""Local smoke project only. Never copy these placeholders to a deployment."""
import secrets
from pathlib import Path

root = Path(".secrets/release-test")
root.mkdir(parents=True, exist_ok=True)
for name in ("app_password","postgres_password","redis_password","supabase","llm"):
    file = root / name
    if not file.exists():
        value = {"supabase":"sb_publishable_local_mock","llm":""}.get(name,secrets.token_hex(32))
        file.write_text(value, encoding="ascii")
        file.chmod(0o444)
(root/"settings").write_text("""ZT_SECRET_DIR=./.secrets/release-test
WEB_PORT=3418
SUPABASE_URL=https://fixture-test.supabase.co
PUBLIC_ORIGIN=https://release.invalid
OSV_ENABLED=false
LLM_ENABLED=false
""",encoding="ascii")
