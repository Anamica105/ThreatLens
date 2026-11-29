"""Actor / malware dossiers: timeline, sectors, active IoCs and hunt outcomes across linked research."""

from fastapi.testclient import TestClient

from app.main import app


def test_actor_and_malware_dossiers():
    with TestClient(app) as c:
        h = {"X-User": "averma"}
        d = c.get("/api/library/actors/storm-2603", headers=h).json()["dossier"]
        assert any(t["research_id"] == "TR-2026-0142" for t in d["timeline"])
        assert {s["sector"] for s in d["sectors"]} >= {"banking_finance", "energy_utilities", "healthcare"}
        assert d["active_iocs"] and all(i["verdict"] not in ("benign", "expired") for i in d["active_iocs"])
        assert d["outcome_counts"].get("suspicious") == 1 and any(o["workspace"] == "Contoso Energy" for o in d["hunt_outcomes"])
        mal = c.get("/api/library/malware", headers=h).json()["items"]
        md = c.get(f"/api/library/malware/{mal[0]['id']}", headers=h).json()["dossier"]
        assert set(md) == {"timeline", "sectors", "active_iocs", "hunt_outcomes", "outcome_counts"}
