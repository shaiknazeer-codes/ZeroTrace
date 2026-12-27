"""Bounded JSON provider I/O. Destinations are never taken from user content."""
import json
from time import monotonic

import httpx

from app.imports import unique, reject


class ProviderFailure(Exception):
    """Only a locally chosen category can leave the transport."""


def classify(response, deadline):
    status = response.status_code
    fallback = {400:"request",401:"credentials",403:"permission",404:"model",
                408:"timeout",422:"request",429:"throttle"}.get(status,"service")
    if status not in (400,403,404,429) or response.headers.get("content-encoding","identity") != "identity":
        return fallback
    data = bytearray()
    try:
        for part in response.iter_bytes():
            if len(data)+len(part)>8192 or monotonic()>deadline:
                return fallback
            data.extend(part)
        error = json.loads(data,object_pairs_hook=unique,parse_constant=reject)["error"]
        for code in (error.get("code"),error.get("type")):
            if code in ("insufficient_quota","billing_hard_limit_reached","project_spend_limit_exceeded",
                        "api_key_spend_limit_exceeded","organization_usage_limit_exceeded"):
                return "quota"
            if code=="model_not_found":
                return "model"
        if error.get("param") in ("response_format","response_format.json_schema.schema"):
            return "schema"
    except (ValueError,AttributeError,KeyError,TypeError,RecursionError):
        pass
    return fallback


def exchange(url, body, deadline, key=None, maximum=1048576):
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError
    headers = {"Accept":"application/json", "Accept-Encoding":"identity"}
    if key:
        headers["Authorization"] = "Bearer " + key
    with httpx.Client(timeout=min(remaining, 12), trust_env=False,
                      follow_redirects=False) as client:
        with client.stream("GET" if body is None else "POST", url, json=body, headers=headers) as r:
            if not r.is_success and key:
                raise ProviderFailure(classify(r,deadline))
            r.raise_for_status()
            if r.headers.get("content-encoding", "identity") != "identity":
                raise ValueError("Unexpected encoding")
            buf = bytearray()
            for chunk in r.iter_bytes():
                if len(buf) + len(chunk) > maximum or monotonic() > deadline:
                    raise ValueError("Response limit")
                buf.extend(chunk)
    obj = json.loads(buf, object_pairs_hook=unique, parse_constant=reject)
    if not isinstance(obj, dict):
        raise ValueError("Invalid response")
    return obj
