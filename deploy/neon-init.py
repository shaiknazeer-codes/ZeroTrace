"""Run in the release image. Read the direct owner URL and app password from stdin."""
import os
import re
import sys
from urllib.parse import urlsplit

import psycopg
from psycopg import sql
from alembic import command
from alembic.config import Config


def main():
    uri = urlsplit(sys.stdin.readline().strip())
    password = sys.stdin.readline().strip()
    if not (re.fullmatch(r"ep-[a-z0-9-]+\.[a-z0-9.-]+\.neon\.tech", uri.hostname or "")
            and uri.path == "/neondb" and uri.username == "neondb_owner"
            and re.fullmatch("[a-f0-9]{64}", password)):
        raise ValueError("Invalid deployment input")
    host = uri.hostname
    tls = "?sslmode=verify-full&sslrootcert=/etc/ssl/certs/ca-certificates.crt"
    owner = f"postgresql://{uri.netloc}/neondb{tls}"
    with psycopg.connect(owner, connect_timeout=15) as conn:
        if not conn.execute("SELECT 1 FROM pg_roles WHERE rolname='zt_app'").fetchone():
            conn.execute(sql.SQL("CREATE ROLE zt_app LOGIN PASSWORD {}").format(sql.Literal(password)))
        conn.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC")
    app = f"postgresql://zt_app:{password}@{host}/neondb{tls}"
    with psycopg.connect(app, connect_timeout=15) as conn:
        if not conn.execute("""SELECT NOT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)
            FROM pg_roles WHERE rolname=current_user""").fetchone()[0]:
            raise RuntimeError("Role too privileged")
    os.environ["DATABASE_URL"] = owner.replace("postgresql:", "postgresql+psycopg:", 1)
    command.upgrade(Config("alembic.ini"), "head")
    with psycopg.connect(app, connect_timeout=15) as conn:
        if not conn.execute("""SELECT row_security_active('reports') AND
            row_security_active('targets') AND row_security_active('assessments')""").fetchone()[0]:
            raise RuntimeError("Tenant isolation missing")
    print("Migrations current. Restricted role and row security verified.")


try:
    main()
except Exception as exc:
    for reason in ("timeout", "certificate", "password authentication", "could not translate",
                   "network is unreachable", "refused", "SSL", "unsupported startup parameter",
                   "endpoint ID", "insecure", "permission denied", "does not exist"):
        if reason.lower() in str(exc).lower():
            print(reason)
    print("Migration stopped", type(exc).__name__, getattr(exc, "sqlstate", None),
          getattr(exc.__cause__, "sqlstate", None))
    sys.exit(1)
