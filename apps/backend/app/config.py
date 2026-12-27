"""File-mounted secrets for the isolated deployment. Never log configuration."""
import os
import re
from pathlib import Path

PRODUCTION = os.getenv("ZT_PRODUCTION") == "true"


def secret(name):
    path = os.getenv(name+"_FILE")
    if path:
        return Path(path).read_text(encoding="utf8").strip()
    if PRODUCTION:
        raise RuntimeError("Missing mounted secret: "+name)
    return os.getenv(name,"")


def password(name):
    value = secret(name)
    if not re.fullmatch("[A-Za-z0-9_-]{32,128}", value):
        raise RuntimeError("Invalid password format: "+name)
    return value


def database_url():
    if not PRODUCTION:
        return os.environ["DATABASE_URL"]
    admin = os.getenv("ZT_MIGRATE") == "true"
    role = "postgres" if admin else "zt_app"
    value = password("POSTGRES_PASSWORD" if admin else "APP_PASSWORD")
    return f"postgresql+psycopg://{role}:{value}@db/zerotrace"


def redis_url():
    if not PRODUCTION:
        return os.environ["REDIS_URL"]
    return "redis://:"+password("REDIS_PASSWORD")+"@redis:6379/0"
