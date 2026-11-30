"""Persona exports: three audience views from the same record; hunt pack carries only active IoCs."""

from fastapi.testclient import TestClient

from app.main import app

RID = "TR-2026-0142"


def _get(c, fmt, ws="acme"):
    r = c.get(f"/api/research/{RID}/export/{fmt}_html?ws={ws}&inline=true", headers={"X-User": "averma"})
    assert r.status_code == 200, r.text[:300]
    return r.text


def test_persona_views():
    with TestClient(app) as c:
        ciso = _get(c, "ciso_brief")
        assert "CISO / Executive Brief" in ciso and "Remediation priority" in ciso and "P1" in ciso
        assert "DORA" in ciso and "Sector relevance" in ciso  # Acme: banking sector drivers
        assert "<pre>" not in ciso and "index=" not in ciso  # no raw query clutter for executives
        soc = _get(c, "soc_hunt_pack")
        assert "Prerequisites checklist" in soc and "<pre>" in soc and "False-positive notes" in soc
        assert "expired / suppressed left out" in soc
        it = _get(c, "it_remediation", ws="northwind")
        assert "CVE-2025-53770" in it and "KB5002768" in it and "added 2025-07-20" in it
        assert "<pre>" not in it

