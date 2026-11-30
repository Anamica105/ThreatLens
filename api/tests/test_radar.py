"""Threat Radar: exposure, hunt readiness, client-mapped queries and hunt status per workspace."""

from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.main import app
from app.models import Workspace


def _radar(c):
    r = c.get("/api/radar", headers={"X-User": "averma"})
    assert r.status_code == 200
    return r.json()


def _map(data, cve, ws):
    t = next(t for t in data["threats"] if cve in t["cves"])
    return t, next(m for m in t["mappings"] if m["workspace_id"] == ws)


def test_radar_states_for_demo_clients():
    with TestClient(app) as c:
        data = _radar(c)
        assert len(data["threats"]) >= 4

        _, m = _map(data, "CVE-2026-123903", "acme")
        assert m["exposure"]["status"] == "exposed" and m["exposure"]["matched"][0]["tag"] == "vmware-vcenter"
        assert m["readiness"]["status"] == "ready"
        assert m["hunt"]["status"] == "in_progress" and m["hunt"]["research_id"].startswith("TR-")
        spl = next(q for q in m["requirements"]["queries"] if q["language"] == "spl")
        assert spl["body"].startswith('index=acme_vmware sourcetype="vmware:vpxd"')
        assert any("src_ip" in p for p in m["requirements"]["prerequisites"])  # field not extracted on the client's source

        _, m = _map(data, "CVE-2026-123903", "contoso")
        assert m["readiness"]["status"] == "partial"
        q = m["requirements"]["queries"][0]
        assert q["fallback"] and "index=contoso_fw" in q["body"] and '"vc01.contoso.energy"' in q["body"]

        _, m = _map(data, "CVE-2026-133323", "acme")
        assert m["exposure"]["status"] == "exposed" and m["readiness"]["status"] == "blind_spot"
        assert m["readiness"]["missing"][0]["category"] == "mitel_appliance"
        assert not [q for q in m["requirements"]["queries"] if q["language"] == "spl"]

        _, m = _map(data, "CVE-2026-124194", "contoso")
        assert m["readiness"]["status"] == "blind_spot" and m["readiness"]["missing"][0]["category"] == "email_trace"
        _, m = _map(data, "CVE-2026-124194", "acme")
        assert m["hunt"]["status"] == "suspicious"
        _, m = _map(data, "CVE-2026-124194", "northwind")
        assert m["readiness"]["status"] == "ready" and {q["language"] for q in m["requirements"]["queries"]} == {"kql", "sigma"}
        assert "DeviceNetworkEvents" in m["requirements"]["queries"][0]["body"]

        _, m = _map(data, "CVE-2026-136716", "contoso")
        assert m["hunt"]["status"] == "clean"
        _, m = _map(data, "CVE-2026-136716", "acme")
        assert m["exposure"]["status"] == "not_applicable"
        _, m = _map(data, "CVE-2026-136716", "northwind")
        assert m["exposure"]["status"] == "unverified"


def test_radar_follows_workspace_inventory():
    with TestClient(app) as c:
        with SessionLocal() as db:
            w = db.get(Workspace, "contoso")
            env = dict(w.environment)
            env["log_sources"] = env["log_sources"] + [{"category": "email_trace", "platform": "splunk", "index": "contoso_o365",
                                                        "sourcetype": "o365:reporting:messagetrace", "status": "active",
                                                        "fields": ["src_user", "recipient", "subject", "message_id"]}]
            w.environment = env
            db.commit()
        try:
            _, m = _map(_radar(c), "CVE-2026-124194", "contoso")
            assert m["readiness"]["status"] == "ready"
        finally:
            with SessionLocal() as db:
                w = db.get(Workspace, "contoso")
                w.environment = {**w.environment, "log_sources": [s for s in w.environment["log_sources"] if s["category"] != "email_trace"]}
                db.commit()
