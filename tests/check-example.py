"""Reject accidentally populated keys in checked-in templates without printing them."""
from pathlib import Path
import re
import subprocess

allowed = {"POSTGRES_PASSWORD":"local_dev_only_change_me","APP_PASSWORD":"local_app_only_change_me"}
for file in (Path(".env.example"),Path("deploy/settings.example")):
    for line in file.read_text().splitlines():
        key,_,val = line.partition("=")
        if key.endswith(("_KEY","_PASSWORD","_TOKEN","_SECRET")) and val.strip()!=allowed.get(key,""):
            raise SystemExit(f"Remove credential value from {file} ({key})")

for name in subprocess.check_output(["git","ls-files","--cached","--others","--exclude-standard","-z"]).decode().split("\0"):
    if not name or not Path(name).is_file():
        continue
    if (Path(name).name.startswith(".env") and name!=".env.example") or name.startswith(".secrets/"):
        raise SystemExit("Unexpected private file in repository")
    if re.search(rb"sk-(?:proj-)?[A-Za-z0-9_-]{35,}|(?:AIza|AQ\.)[A-Za-z0-9_-]{30,}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----|sb_secret_[a-zA-Z0-9_-]{20,}",Path(name).read_bytes()):
        raise SystemExit(f"Possible credential in {name}. Remove and rotate it.")
print("Example and repository credential checks passed")
