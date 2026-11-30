"""Zero-Day Fast-Track: KEV / EPSS / NVD cross-check, client exposure, priority, workarounds and Broad Sweep queries."""

from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app import vulns
from app.config import get_settings
from app.db import SessionLocal
from app.main import app
from app.models import FeedItem, Workspace

CVE = "CVE-2026-990001"
H = {"X-User": "averma"}


def _seed():
    with SessionLocal() as db:
        if not db.get(FeedItem, "zd-test-kev"):
            db.add(FeedItem(id="zd-test-kev", vendor_id="cisa_kev", url=f"https://nvd.nist.gov/vuln/detail/{CVE}",
                            title=f"CISA adds {CVE} to KEV: Ivanti Connect Secure Authentication Bypass",
                            summary="Ivanti Connect Secure: authentication bypass in the web component of the VPN appliance. "
                                    "Required action: Apply mitigations per vendor instructions.",
                            published=datetime(2026, 11, 28, tzinfo=timezone.utc), cves=[CVE], actors=[], malware=[]))
        w = db.query(Workspace).first()
        env = dict(w.environment or {})
        if not any(t.get("tag") == "ivanti-connect-secure" for t in env.get("tech_stack", [])):
            env["tech_stack"] = [*env.get("tech_stack", []), {"tag": "ivanti-connect-secure", "name": "Ivanti Connect Secure"}]
            w.environment = env
        db.commit()
        return w.id


def test_kev_cve_gives_act_now_card_with_client_exposure_and_queries():
    with TestClient(app) as c:
        wid = _seed()
        r = c.post("/api/zeroday", json={"cve": CVE.lower()}, headers=H)
        assert r.status_code == 200, r.text
        b = r.json()
        assert b["cve"] == CVE and b["kev"]["listed"] and b["kev"]["required_action"].startswith("Apply mitigations")
        assert b["lookups"]["nvd"] == "disabled"  # tests run without live enrichment
        assert b["priority"]["level"] == "act_now"
        assert b["archetype"]["id"] == "edge_device"
        top = b["clients"][0]
        assert top["workspace_id"] == wid and top["matched"]
        assert b["workarounds"][0]["source"] == "CISA KEV" and b["compromise_checks"]
        assert b["corroboration"]["state"] == "corroborated" and "A1" in b["corroboration"]["codes"]
        s1 = [d for d in b["detections"] if d["queries"]["s1ql"]["broad"]]
        assert s1 and all("event.type" in d["queries"]["s1ql"]["broad"]["body"] for d in s1)
        assert {d["stage_no"] for d in b["detections"]} >= {1, 4}


def test_product_only_is_unverified_and_never_act_now_without_evidence():
    with TestClient(app) as c:
        b = c.post("/api/zeroday", json={"product": "Acme Widget Server", "description": "Unauthenticated file upload leads to a web shell."},
                   headers=H).json()
        assert b["cve"] is None and b["lookups"]["kev"] == "no_cve"
        assert b["corroboration"]["state"] == "single_source_unverified"
        assert b["priority"]["level"] != "act_now" and b["detections"]


def test_epss_and_nvd_when_enrichment_is_on(monkeypatch):
    monkeypatch.setattr(get_settings(), "cve_enrichment", True)
    monkeypatch.setattr(vulns, "kev_catalog", lambda db, c: ({"items": {}}, "cache"))
    monkeypatch.setattr(vulns, "epss_lookup", lambda db, cves, c: ({cves[0]: {"epss": 0.71, "percentile": 0.99, "date": "2026-11-29"}}, "live"))
    monkeypatch.setattr(vulns, "nvd_lookup", lambda db, cve, c: ({"exists": True, "status": "Analyzed", "description": "SQL injection in Example CMS.",
                                                                    "cvss": {"score": 9.8, "severity": "CRITICAL"}, "cwes": ["CWE-89"],
                                                                    "cpes": [{"criteria": "cpe:2.3:a:example:cms:*:*:*:*:*:*:*:*",
                                                                              "versionStartIncluding": "4.0", "versionEndExcluding": "4.2.7"}],
                                                                    "references": [{"url": "https://example.com/advisory", "tags": ["Vendor Advisory"]}]}, "live"))
    with TestClient(app) as c:
        b = c.post("/api/zeroday", json={"cve": "CVE-2026-990002"}, headers=H).json()
        assert b["epss"]["epss"] == 0.71 and b["cvss"] == 9.8 and b["priority"]["level"] == "act_now"
        assert b["affected_versions"] == ["example cms >= 4.0, < 4.2.7"]
        assert any("EPSS 71.0%" in r for r in b["priority"]["reasons"])
        assert any(w.get("link") and "example.com/advisory" in w["text"] for w in b["workarounds"])


def test_validation():
    with TestClient(app) as c:
        assert c.post("/api/zeroday", json={}, headers=H).status_code == 422
        assert c.post("/api/zeroday", json={"cve": "not-a-cve"}, headers=H).status_code == 422
        assert c.post("/api/zeroday", json={"product": "x"}, headers=H).status_code == 422
