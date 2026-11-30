"""Client-owned domains/hosts/ranges are target assets, never IoCs; the inventory editor drives Threat Radar."""

from fastapi.testclient import TestClient

from app import intake
from app.client_assets import AssetIndex, ClientAssets
from app.db import SessionLocal
from app.main import app
from app.pipeline.stages import build_ioc_queries


def _index():
    import ipaddress
    return AssetIndex([ClientAssets("contoso", "Contoso Energy", domains=["contoso.energy"], hostnames={"web-07"},
                                    networks=[ipaddress.ip_network("203.0.113.32/27")])])


def test_asset_index_matches_domains_hosts_ranges_urls_emails():
    idx = _index()
    assert idx.match("domain", "vc01.contoso.energy").matched == "*.contoso.energy"
    assert idx.match("domain", "contoso.energy").kind == "domain"
    assert idx.match("domain", "vc01.contoso[.]energy") is not None  # defanged
    assert idx.match("domain", "notcontoso.energy") is None
    assert idx.match("domain", "web-07").kind == "hostname"
    assert idx.match("ipv4", "203.0.113.40").kind == "ip_range"
    assert idx.match("ipv4", "203.0.113.90") is None
    assert idx.match("url", "hxxps://portal.contoso.energy/login").workspace_id == "contoso"
    assert idx.match("url", "https://evil.example/contoso.energy") is None
    assert idx.match("email", "it@contoso.energy") is not None
    assert idx.match("sha256", "a" * 64) is None


def test_seeded_inventory_includes_domains_and_tech_assets():
    with TestClient(app):
        with SessionLocal() as db:
            idx = AssetIndex.load(db)
        assert idx.match("domain", "vc01.contoso.energy").workspace_id == "contoso"
        assert idx.match("domain", "micollab-01.acmebank.com").workspace_id == "acme"
        assert idx.match("domain", "evil-updates.top") is None


EMAIL = b"""From: Sam <sam@vendor.example>
To: intake@threatlens.example
Subject: vCenter exploitation
Message-ID: <assets-1@vendor.example>
Content-Type: text/plain; charset=utf-8

Exploitation seen against careers.contoso-energy[.]com from 185.220.101[.]45 and evil-updates[.]top.
"""


def test_intake_keeps_client_hosts_out_of_iocs():
    with TestClient(app):
        with SessionLocal() as db:
            p = intake.parse_email(EMAIL, db)
    values = {i["value"] for i in p["iocs"]}
    assert "evil-updates.top" in values and "185.220.101.45" in values
    assert "careers.contoso-energy.com" not in values
    assert p["target_assets"][0]["value"] == "careers.contoso-energy.com" and p["target_assets"][0]["workspace_id"] == "contoso"


def test_retro_hunts_never_include_client_assets():
    with TestClient(app):
        with SessionLocal() as db:
            qs = build_ioc_queries(db, ["sigma"], 30, {"domain": {"vc01.contoso.energy": ["S1"], "evil-updates.top": ["S1"]}})
    vals = {v for q in qs for v in q.get("ioc_values", [])}
    assert "evil-updates.top" in vals and "vc01.contoso.energy" not in vals


def test_inventory_editor_updates_radar_and_requires_lead():
    with TestClient(app) as c:
        env = c.get("/api/workspaces/contoso/environment", headers={"X-User": "averma"}).json()
        assert "contoso.energy" in env["domains"]
        body = {**env, "log_sources": env["log_sources"] + [
            {"category": "email_trace", "platform": "splunk", "sourcetype": "o365:reporting:messagetrace", "index": "contoso_o365",
             "fields": ["src_user", "recipient", "subject", "message_id"]}]}
        assert c.put("/api/workspaces/contoso/environment", json=body, headers={"X-User": "averma"}).status_code == 403
        r = c.put("/api/workspaces/contoso/environment", json=body, headers={"X-User": "skapoor"})
        assert r.status_code == 200, r.text
        try:
            radar = c.get("/api/radar", headers={"X-User": "averma"}).json()
            t = next(t for t in radar["threats"] if "CVE-2026-124194" in t["cves"])
            assert next(m for m in t["mappings"] if m["workspace_id"] == "contoso")["readiness"]["status"] == "ready"
            bad = {**env, "domains": ["not a domain"], "ip_ranges": ["10.0.0.0/33"]}
            r = c.put("/api/workspaces/contoso/environment", json=bad, headers={"X-User": "skapoor"})
            assert r.status_code == 422 and "Not a domain" in r.json()["detail"] and "CIDR" in r.json()["detail"]
        finally:
            assert c.put("/api/workspaces/contoso/environment", json=env, headers={"X-User": "skapoor"}).status_code == 200
