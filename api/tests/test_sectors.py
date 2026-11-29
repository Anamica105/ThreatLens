"""Sector-first client model: relevance score, hunt packs, sector-only clients and the profile API."""

from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.main import app
from app.models import Workspace
from app.sectors import SECTOR_PROFILES, relevance, sector_for_industry


def test_relevance_factors_and_bands():
    r = relevance("banking_finance", text="New campaign", target_sectors=["banking_finance"], actors=["BlueNoroff"],
                  technologies=["citrix-netscaler"])
    kinds = {f["kind"]: f["points"] for f in r["factors"]}
    assert kinds == {"explicit_targeting": 40, "actor_history": 35, "technology": 25}  # Lazarus alias, weight 3 -> 36 capped 35
    assert r["score"] == 100 and r["band"] == "critical"
    r = relevance("healthcare", text="Hospitals hit by ransomware", actors=["Akira"])
    assert r["factors"][0] == {"kind": "explicit_targeting", "points": 20, "evidence": "Reporting mentions “hospital”"}
    assert r["band"] == "low"  # Akira is not in the healthcare profile -> no actor points
    assert relevance(None)["score"] == 0
    assert sector_for_industry("Banking") == "banking_finance" and sector_for_industry("Energy") == "energy_utilities"
    assert set(SECTOR_PROFILES) == {"banking_finance", "energy_utilities", "healthcare", "technology_saas", "government", "retail"}


def _mapping(c, tid, wid):
    t = next(t for t in c.get("/api/radar", headers={"X-User": "averma"}).json()["threats"] if t["id"] == tid)
    return next(m for m in t["mappings"] if m["workspace_id"] == wid)


def test_sector_only_client_gets_hunt_pack_with_placeholders():
    with TestClient(app) as c:
        with SessionLocal() as db:
            w = db.get(Workspace, "northwind")
            saved = (w.environment, w.dialect)
        try:
            assert c.delete("/api/workspaces/northwind/environment", headers={"X-User": "averma"}).status_code == 403
            assert c.delete("/api/workspaces/northwind/environment", headers={"X-User": "skapoor"}).status_code == 204
            r = c.put("/api/workspaces/northwind/profile", json={"sector": "healthcare", "region": "UK", "dialect": "aql"},
                      headers={"X-User": "skapoor"})
            assert r.status_code == 200
            m = _mapping(c, "AT-2026-0418", "northwind")  # Mitel MiCollab, reporting names healthcare
            assert m["mode"] == "sector" and m["readiness"]["status"] == "unverified"
            assert m["sector"]["score"] == 65 and m["sector"]["band"] == "high"
            hp = m["hunt_pack"]
            assert hp["dialect"] == "aql" and "Healthcare" in hp["rationale"]
            assert hp["prerequisites"][0]["verify"] == "Verify if Mitel MiCollab is deployed"
            log = next(p for p in hp["prerequisites"] if p["kind"] == "log_source")
            assert log["placeholder"] == "<your_micollab_log_source>" and "mitel:micollab:access" in log["log_source"]
            aql = next(q for q in hp["queries"] if q["dialect"] == "aql")
            assert "ILIKE '<your_micollab_log_source>'" in aql["body"] and aql["lint"] == []
            assert any(q["dialect"] == "sigma" for q in hp["queries"])
            assert c.put("/api/workspaces/northwind/profile", json={"sector": "space"}, headers={"X-User": "skapoor"}).status_code == 422
        finally:
            with SessionLocal() as db:
                w = db.get(Workspace, "northwind")
                w.environment, w.dialect = saved
                db.commit()


def test_inventory_client_keeps_verified_states_and_spl_placeholders():
    with TestClient(app) as c:
        m = _mapping(c, "AT-2026-0412", "acme")
        assert m["mode"] == "inventory" and m["readiness"]["status"] == "ready"  # Option B: inventory still upgrades
        spl = next(q for q in m["hunt_pack"]["queries"] if q["dialect"] == "spl")
        assert spl["body"].startswith("index=<your_vcenter_index>")
        assert m["requirements"]["queries"][0]["body"].startswith('index=acme_vmware')  # inventory-mapped query unchanged
