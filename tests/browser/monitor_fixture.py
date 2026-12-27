"""Synthetic monitoring only in the internal walkthrough network."""
import os
from datetime import datetime, timezone

assert "isolated_app@" in os.environ["DATABASE_URL"]
from app import monitor, targets

collector = monitor.collector


def proof(row):
    assert row["hostname"] == "site.fixture.org"
    return ("192.0.2.1",)


async def measurement(host, address):
    assert (host, address) == ("site.fixture.org", "192.0.2.1")
    return {"outcome":"response", "http_status":200, "latency_ms":123,
            "certificate_until":datetime(2030,1,1,tzinfo=timezone.utc)}


targets.check_proof = proof
monitor.measure = measurement
