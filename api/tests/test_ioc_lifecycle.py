"""IoC lifecycle: TTL, confidence, suppression, active-only exports, computed fields never persisted."""

from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app import ioc_lifecycle, osint
from app.db import SessionLocal
from app.main import app
from app.models import Research

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)


def _rec(*iocs):
    return {"sources": [{"id": "S1", "published": "2026-11-25", "reliability": "A"}, {"id": "S2", "published": "2026-11-26", "reliability": "B"}],
            "iocs": [dict(i) for i in iocs]}


def test_states_ttl_confidence_and_suppression():
    rec = ioc_lifecycle.annotate(_rec(
        {"type": "ipv4", "value": "203.0.113.7", "verdict": "malicious", "role": "C2", "source_ids": ["S1", "S2"]},
        {"type": "ipv4", "value": "198.51.100.9", "verdict": "malicious", "source_ids": ["S1"], "intel_first_seen": "2026-11-01"},
        {"type": "ipv4", "value": "104.16.1.1", "verdict": "malicious", "source_ids": ["S1"]},
        {"type": "ipv4", "value": "8.8.8.8", "verdict": "unknown", "source_ids": ["S1"]},
        {"type": "sha256", "value": "a" * 64, "verdict": "malicious", "source_ids": ["S1"]},
        {"type": "domain", "value": "evil[.]example", "verdict": "suspicious", "source_ids": ["S2"], "excluded": True},
    ), osint.EXPIRY_DEFAULTS, now=NOW)
    fresh, old, cdn, dns, hash_, excl = rec["iocs"]
    assert fresh["state"] == "active" and fresh["ttl_days"] == 14 and fresh["valid_until"].startswith("2026-12-09")
    assert fresh["confidence"] >= 70  # malicious + role + 2 sources + reliability A, early in its TTL
    assert old["state"] == "expired" and old["confidence"] <= 25  # first seen 29 days ago > 14-day TTL
    assert cdn["state"] == "suppressed" and cdn["suppression"]["reason"] == "cdn" and "Cloudflare" in cdn["suppression"]["detail"]
    assert dns["state"] == "suppressed" and dns["suppression"]["detail"] == "Public DNS resolver"
    assert hash_["state"] == "active" and hash_["ttl_days"] == 365
    assert excl["state"] == "suppressed" and excl["suppression"]["reason"] == "analyst"
    assert [i["value"] for i in ioc_lifecycle.active(rec)] == ["203.0.113.7", "a" * 64]
    ioc_lifecycle.strip(rec)
    assert not any(k in i for i in rec["iocs"] for k in ioc_lifecycle.COMPUTED_KEYS)


def test_exports_carry_only_active_iocs_and_record_view_shows_all():
    with TestClient(app) as c:
        rid = "TR-2026-0142"  # ToolShell: indicators first seen in July 2025, so every IP and domain is past its TTL
        rec = c.get(f"/api/research/{rid}", headers={"X-User": "averma"}).json()["record"]
        states = {i["state"] for i in rec["iocs"]}
        assert "expired" in states and all("confidence" in i for i in rec["iocs"])
        csv = c.get(f"/api/research/{rid}/export/iocs_csv", headers={"X-User": "averma"}).text
        active = [i for i in rec["iocs"] if i["state"] == "active"]
        assert len(csv.strip().splitlines()) - 1 == len(active)
        with SessionLocal() as db:  # nothing computed was written back
            stored = db.get(Research, rid).record["iocs"]
        assert not any("state" in i or "confidence" in i for i in stored)
