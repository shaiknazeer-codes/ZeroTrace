"""Strict, versioned public package coordinates. Never dereference PURLs."""
import re
from urllib.parse import unquote

ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI", "maven": "Maven",
              "nuget": "NuGet", "cargo": "crates.io", "golang": "Go"}


def coordinate(component, name):
    purl = component.purl
    if not purl:
        return None
    match = re.fullmatch(r"pkg:([a-z]+)/([^?#]+)@([^/@?#]+)", purl)
    if not match:
        return None
    kind, path, version = match.groups()
    path = unquote(path)
    version = unquote(version)
    if (kind not in ECOSYSTEMS or path != name or version != component.version
            or not re.fullmatch(r"[vV]?\d[A-Za-z0-9.+_-]{0,63}", version)
            or any(p in {"",".",".."} for p in path.split("/"))):
        return None
    if kind == "maven":
        if not component.group or path.count("/") != 1:
            return None
        path = path.replace("/", ":")
    elif kind == "npm":
        if not re.fullmatch(r"(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+", path):
            return None
    elif kind != "golang" and ("/" in path or "@" in path):
        return None
    return {"ecosystem": ECOSYSTEMS[kind], "name": path, "version": version}
