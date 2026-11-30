"""Tiered source verification: NATO codes, the corroboration gate (quarantine), Tier-1 gating and the feed registry API."""

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app import corroboration, ioc_lifecycle, osint, source_registry, sources
from app.digest_view import serialize
from app.main import app

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
LEAD, HUNTER = {"X-User": "skapoor"}, {"X-User": "averma"}


def test_classify_codes():
    c = source_registry.classify
    tier1 = next(v for v in sources.VENDORS if v["id"] == "unit42")
    assert c("https://unit42.paloaltonetworks.com/x", tier1)["code"] == "B2"
    assert c("https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-001a") == {
        "tier": "tier1_verified", "code": "A1", "label": "Official Advisory", "kind": "psirt"}
    assert c("https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-1234")["label"] == "Vendor PSIRT"
    assert c("https://msrc.microsoft.com/blog/2026/01/hello")["code"] == "D4"  # PSIRT host, but not an advisory path
    assert c("https://nvd.nist.gov/vuln/detail/CVE-2026-1234")["code"] == "A2"
    assert c("https://github.com/advisories/GHSA-xxxx-yyyy-zzzz")["kind"] == "github_advisory"
    assert c("https://www.bleepingcomputer.com/news/security/x/")["code"] == "C3"
    assert c("https://someblog.example/post") == {"tier": "tier2_discovered", "code": "D4", "label": "Unverified OSINT", "kind": "open_web"}
    assert c("", origin="seed_text")["code"] == "F6"


def _rec(*sources_, iocs=(), claims=()):
    return {"sources": [dict(s) for s in sources_], "iocs": [dict(i) for i in iocs], "claims": [dict(c) for c in claims]}


def test_single_source_d4_iocs_are_quarantined_and_left_out_of_exports():
    rec = ioc_lifecycle.annotate(_rec(
        {"id": "S1", "url": "https://someblog.example/a", "published": "2026-11-28"},
        {"id": "S2", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1", "origin": "nvd", "published": "2026-11-28"},
        iocs=[{"type": "ipv4", "value": "203.0.113.7", "verdict": "malicious", "source_ids": ["S1"]},
              {"type": "ipv4", "value": "203.0.113.8", "verdict": "malicious", "source_ids": ["S1", "S2"]}],
        claims=[{"text": "only the blog says so", "source_ids": ["S1"]}]), osint.EXPIRY_DEFAULTS, now=NOW)
    lone, confirmed = rec["iocs"]
    assert lone["state"] == "quarantined" and lone["corroboration"]["codes"] == ["D4"]
    assert confirmed["state"] == "active" and confirmed["corroboration"]["state"] == "corroborated"
    assert rec["claims"][0]["single_source_unverified"]
    assert rec["corroboration"]["state"] == "single_source_unverified" and rec["corroboration"]["quarantined_iocs"] == 1
    assert rec["sources"][0]["code"] == "D4" and rec["sources"][1]["code"] == "A2"
    assert [i["value"] for i in ioc_lifecycle.active(rec)] == ["203.0.113.8"]
    # computed keys never persist
    ioc_lifecycle.strip(rec)
    assert "corroboration" not in rec and "code" not in rec["sources"][0] and "single_source_unverified" not in rec["claims"][0]


def test_tier1_record_is_corroborated_and_seed_text_is_trusted():
    rec = ioc_lifecycle.annotate(_rec(
        {"id": "S1", "url": "https://unit42.paloaltonetworks.com/x", "published": "2026-11-28"},
        {"id": "S2", "url": "", "origin": "seed_text", "published": "2026-11-28"},
        iocs=[{"type": "ipv4", "value": "203.0.113.9", "verdict": "malicious", "source_ids": ["S2"]}]), osint.EXPIRY_DEFAULTS, now=NOW)
    assert rec["iocs"][0]["state"] == "active"
    assert rec["corroboration"] == {"state": "corroborated", "codes": ["B2"], "tier1_sources": 1, "quarantined_iocs": 0, "unverified_claims": 0}


def test_hunt_filter_keeps_corroborated_values():
    srcs = [{"id": "S1", "url": "https://someblog.example/a"}, {"id": "S2", "url": "https://www.cisa.gov/x"}]
    low = corroboration.low_trust_sids(srcs)
    assert low == {"S1"}
    assert not corroboration.keep_for_hunt(["S1"], low)
    assert corroboration.keep_for_hunt(["S1", "S2"], low) and corroboration.keep_for_hunt([], low)


def _cluster(*vendor_ids):
    arts = [{"url": f"https://{v}.example/a", "title": "t", "publisher": v, "vendor_id": v, "reliability": "B", "published": NOW}
            for v in vendor_ids]
    return {"id": "c", "title": "t", "label": "l", "summary": "", "score": 1, "why": [], "grouped_by": "cve", "cves": [], "actors": [],
            "malware": [], "articles": arts, "independent_vendors": len(arts), "government": False, "kev": False,
            "first_seen": NOW, "newest": NOW, "key": ["k"]}


def test_only_tier1_clusters_are_verified():
    assert serialize(_cluster("unit42"), [], None)["verified"]
    out = serialize(_cluster("someblog"), [], None)
    assert not out["verified"] and out["sources"][0]["tier"] == "tier2_discovered" and out["sources"][0]["code"] == "D4"


def test_registry_api_permissions_add_promote_toggle_delete(monkeypatch):
    monkeypatch.setattr(sources, "is_public_url", lambda u: "127.0.0.1" not in u)  # no DNS in tests
    with TestClient(app) as c:
        feeds = c.get("/api/sources/feeds", headers=HUNTER).json()["feeds"]
        assert any(f["id"] == "unit42" and f["tier"] == "tier1_verified" and f["builtin"] for f in feeds)
        body = {"name": "Example Research Blog", "url": "https://research.example.com/feed.xml", "code": "C3"}
        assert c.post("/api/sources/feeds", json=body, headers=HUNTER).status_code == 403
        assert c.post("/api/sources/feeds", json={**body, "code": "B2"}, headers=LEAD).status_code == 422
        assert c.post("/api/sources/feeds", json={**body, "url": "http://127.0.0.1/feed"}, headers=LEAD).status_code == 422
        r = c.post("/api/sources/feeds", json=body, headers=LEAD)
        assert r.status_code == 200
        new = next(f for f in r.json()["feeds"] if f["id"] == "example_research_blog")
        assert new["tier"] == "tier2_discovered" and not new["can_trigger_autorun"]
        assert source_registry.tier_of("example_research_blog") == "tier2_discovered"

        assert c.post("/api/sources/feeds/example_research_blog/promote", headers=HUNTER).status_code == 403
        f = next(f for f in c.post("/api/sources/feeds/example_research_blog/promote", headers=LEAD).json()["feeds"]
                 if f["id"] == "example_research_blog")
        assert f["tier"] == "tier1_verified" and f["code"] == "B2" and f["promoted_by"] == "skapoor"
        assert source_registry.tier_of("example_research_blog") == "tier1_verified"

        c.put("/api/sources/feeds/example_research_blog", json={"enabled": False}, headers=LEAD)
        assert not any(v["id"] == "example_research_blog" for v in sources.VENDORS)  # disabled feeds leave the live list
        assert c.delete("/api/sources/feeds/unit42", headers=LEAD).status_code == 409  # built-ins: disable only
        assert c.delete("/api/sources/feeds/example_research_blog", headers=LEAD).status_code == 204
        assert not any(f["id"] == "example_research_blog" for f in c.get("/api/sources/feeds", headers=LEAD).json()["feeds"])


def test_nvd_references_kept_for_tier2_discovery():
    from app.vulns import parse_nvd

    out = parse_nvd({"vulnerabilities": [{"cve": {"id": "CVE-2026-1", "references": [
        {"url": "https://vendor.example/advisory/1", "tags": ["Vendor Advisory"]}, {"url": "https://github.com/advisories/GHSA-a"}]}}]})
    assert out["references"] == [{"url": "https://vendor.example/advisory/1", "tags": ["Vendor Advisory"]},
                                 {"url": "https://github.com/advisories/GHSA-a", "tags": []}]
