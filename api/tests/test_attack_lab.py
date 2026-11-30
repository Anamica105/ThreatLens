"""Attack Lab v2: curated library shape, diagram integrity, sanitized teaching content, on-demand generation, curation API."""

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app import attack_lab, attack_lab_gen
from app.attack_lab_archetypes import STAGE_IDS
from app.attack_lab_sanitize import check, clean_text
from app.db import SessionLocal
from app.main import app
from app.models import AttackLabEntry, FeedItem

H = {"X-User": "averma"}
LEAD = {"X-User": "skapoor"}


def _mockup_text(m: dict, target: str) -> str:
    if target == "url":
        return m.get("url", "")
    if target == "body":
        return m.get("body", "")
    if target.startswith("header:"):
        return dict(m.get("headers", [])).get(target.split(":", 1)[1], "")
    if target.startswith("line:"):
        return m.get("lines", [])[int(target.split(":")[1])]
    node = next((n for n in m.get("nodes", []) if n["id"] == target), None)
    return (node or {}).get("cmd", "") + (node or {}).get("image", "")


def test_curated_library_v2():
    slugs = [e["slug"] for e in attack_lab.ENTRIES]
    assert {"clickfix-stealc-asyncrat", "drupal-installer-takeover", "mitel-micollab-upload-rce", "sap-netweaver-jndi"} <= set(slugs)
    assert attack_lab.BY_SLUG["sap-netweaver-jndi"]["verified"] is False  # analyst-described, needs the SAP note
    for e in attack_lab.ENTRIES:
        assert [s["stage"] for s in e["stages"]] == STAGE_IDS, e["slug"]
        ids = {n["id"] for n in e["diagram"]["nodes"]}
        assert {n["stage"] for n in e["diagram"]["nodes"] if n["stage"]} == {1, 2, 3, 4, 5}, e["slug"]
        assert all(ed["from"] in ids and ed["to"] in ids for ed in e["diagram"]["edges"]), e["slug"]
        for s in e["stages"]:
            assert s["concept"]["points"] and s["concept"]["blind_spot"] and s["impact"]["before"] and s["impact"]["after"], (e["slug"], s["stage"])
            for m in s["visual"]:
                for f in m.get("flags", []):  # every red callout points at text that is really there
                    assert f["match"] in _mockup_text(m, f["target"]), (e["slug"], s["stage"], f)
        assert check(e) == [], (e["slug"], check(e))
        assert "<" + "product>" not in str(e) and "<" + "host>" not in str(e), e["slug"]  # every placeholder filled


def test_sanitizer():
    assert clean_text("GET https://evil.com/a from 45.77.201.11") == "GET hxxps://evil[.]com/a from 203.0.113.46"
    assert clean_text("https://verify-cdn.example/x") == "https://verify-cdn.example/x"
    assert clean_text("${jndi:ldap://x.y/a}") == "<JNDI lookup redacted>"
    assert clean_text("<?php eval($_POST['x']); ?>") == "<?php <web shell redacted>; ?>"
    assert clean_text("-enc " + "A" * 80).endswith("…[truncated]")
    assert check({"stages": [{"visual": ["evil.com 8.8.8.8"]}]}) == ["Live-looking host evil.com", "Non-documentation IP 8.8.8.8"]


def _kev(cve: str, title: str, summary: str):
    with SessionLocal() as db:
        if not db.get(FeedItem, f"https://nvd.nist.gov/vuln/detail/{cve}"):
            db.add(FeedItem(id=f"https://nvd.nist.gov/vuln/detail/{cve}", vendor_id="cisa_kev", url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                            title=f"CISA adds {cve} to KEV: {title}", summary=summary, published=datetime(2026, 11, 28, tzinfo=timezone.utc),
                            cves=[cve], actors=[], malware=[]))
            db.commit()


def _gen(query, **kw):
    with SessionLocal() as db:
        row = attack_lab_gen.start(db, query, "averma", background=False, **kw)
        return row.slug, row.state, row.data, row.error


def test_generate_offline_from_cve_url_name_and_research():
    with TestClient(app):
        _kev("CVE-2026-777001", "Acme Gateway Authentication Bypass", "Acme Gateway VPN appliance: authentication bypass lets attackers reach /admin/upload.action.")
        slug, state, data, err = _gen("CVE-2026-777001")
        assert state == "ready", err
        assert data["archetype"] == "edge_device" and data["generation"]["mode"] == "template"
        assert data["cves"] == ["CVE-2026-777001"] and data["severity"] == "critical" and "Acme Gateway" in data["stages"][0]["concept"]["points"][0]
        assert "/admin/upload.action" in str(data["diagram"]) and check(data) == []

        page = {"title": "Akira hits hospitals via VPN", "text": "Akira ransomware encrypts file servers after VPN access. C2 at 45.77.201.11 and evil-c2.com."}
        slug, state, data, err = _gen("https://blog.vendor.example/akira-hospitals", fetch_url=lambda u: page)
        assert state == "ready", err
        assert data["archetype"] == "ransomware" and "healthcare" in data["sectors"] and check(data) == []
        assert data["references"][0]["url"] == "https://blog.vendor.example/akira-hospitals"

        slug, state, data, err = _gen("ClickFix fake captcha lure delivering Lumma stealer")
        assert state == "ready" and data["archetype"] == "phishing_clickfix", err

        slug, state, data, err = _gen("ToolShell study", research_id="TR-2026-0142")
        assert state == "ready" and data["archetype"] == "web_app_rce" and "CVE-2025-53770" in data["cves"], err
        assert data["generation"]["research_id"] == "TR-2026-0142"


def test_generate_api_dedupes_and_curation_is_lead_only():
    with TestClient(app) as c:
        with SessionLocal() as db:
            db.query(AttackLabEntry).filter(AttackLabEntry.query_key == "lazarus crypto exchange rat").delete()
            db.commit()
        r = c.post("/api/attack-lab/generate", json={"query": "Lazarus crypto exchange RAT"}, headers=H)
        assert r.status_code == 202
        slug = r.json()["slug"]
        attack_lab_gen._threads[slug].join(30)
        again = c.post("/api/attack-lab/generate", json={"query": "lazarus  crypto exchange RAT"}, headers=H).json()
        assert again["slug"] == slug  # same study reopens instead of duplicating
        d = c.get(f"/api/attack-lab/{slug}", headers=H).json()
        assert d["state"] == "ready" and d["origin"] == "generated" and d["verified"] is False and d["generation"]["mode"] == "template"
        assert any(e["slug"] == slug for e in c.get("/api/attack-lab", headers=H).json()["entries"])
        assert c.post(f"/api/attack-lab/{slug}/verify", headers=H).status_code == 403
        assert c.post(f"/api/attack-lab/{slug}/verify", headers=LEAD).json()["verified"] is True
        r = c.post(f"/api/attack-lab/{slug}/operationalize", headers=H)
        assert r.status_code == 200 and r.json()["threat_id"] == f"AL-{slug}"[:64]
        assert c.delete("/api/attack-lab/clickfix-stealc-asyncrat", headers=LEAD).status_code == 404  # curated entries stay
        assert c.delete(f"/api/attack-lab/{slug}", headers=H).status_code == 403
        assert c.delete(f"/api/attack-lab/{slug}", headers=LEAD).status_code == 204
        assert c.get(f"/api/attack-lab/{slug}", headers=H).status_code == 404


def test_curated_detail_and_operationalize():
    with TestClient(app) as c:
        d = c.get("/api/attack-lab/drupal-installer-takeover", headers=H).json()
        assert d["origin"] == "curated" and d["stages"][0]["visual"][0]["kind"] == "browser"
        assert c.post("/api/attack-lab/drupal-installer-takeover/operationalize", headers=H).status_code == 200
        radar = c.get("/api/radar", headers=H).json()
        t = next(x for x in radar["threats"] if x["id"] == "AL-drupal-installer-takeover")
        m = next(x for x in t["mappings"] if x["workspace_id"] == "contoso")
        assert m["exposure"]["status"] == "exposed"  # Contoso's inventory lists Drupal


def test_generated_entry_sectors_and_technologies():
    with TestClient(app):
        _kev("CVE-2026-777002", "Mitel MiCollab Weak Authentication", "Mitel MiCollab: weak authentication lets an attacker access information for purposes of pre-staged content.")
        slug, state, data, err = _gen("CVE-2026-777002")
        assert state == "ready", err
        assert "mitel-micollab" in data["technologies"]  # Threat Radar can map it to clients running MiCollab
        assert "retail" not in data["sectors"]  # "purposes" must not match the retail keyword "pos"
