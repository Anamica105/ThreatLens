"""Hunter's Cockpit payload for Threat Radar threats."""

from fastapi.testclient import TestClient

from app import radar
from app.main import app


def test_radar_threat_cockpit():
    with TestClient(app) as c:
        tid = radar.THREATS[0]["id"]
        r = c.get(f"/api/radar/threats/{tid}/cockpit", headers={"X-User": "averma"})
        assert r.status_code == 200
        b = r.json()
        assert len(b["brief"]) == 3 and b["prerequisites"]
        assert b["detections"] and all(d["stage_no"] in range(1, 6) for d in b["detections"])
        assert any(d["queries"]["s1ql"]["broad"] for d in b["detections"])
        if "cisa_kev" in radar.THREATS[0]["exploitation_status"]:
            assert b["reliability"]["kev"]["listed"] and "A1" in b["reliability"]["codes"]
        assert c.get("/api/radar/threats/NOPE/cockpit", headers={"X-User": "averma"}).status_code == 404


def test_operationalized_attack_lab_threat_keeps_its_archetype():
    with TestClient(app) as c:
        r = c.post("/api/attack-lab/clickfix-stealc-asyncrat/operationalize", headers={"X-User": "skapoor"})
        assert r.status_code in (200, 201)
        tid = r.json().get("threat_id") or r.json().get("id")
        b = c.get(f"/api/radar/threats/{tid}/cockpit", headers={"X-User": "averma"}).json()
        assert b["archetype"]["id"] == "phishing_clickfix"
