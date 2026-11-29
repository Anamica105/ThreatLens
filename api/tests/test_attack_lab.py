"""Attack Lab: catalogue shape, sanitized artifacts, operationalize into Threat Radar."""

import ipaddress
import re

from fastapi.testclient import TestClient

from app import attack_lab
from app.main import app

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]
HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+(com|net|org|io|ru|cn|xyz|top|info)\b", re.I)
ALLOWED_HOSTS = {"python-requests"}


def _all_text(e: dict) -> str:
    parts = []
    for s in e["stages"]:
        for a in s["practical"]["artifacts"]:
            parts.append(a["content"])
        for t in s["practical"]["telemetry"]:
            parts.append(t["line"])
    return "\n".join(parts)


def test_catalog_has_five_entries_with_five_ordered_stages():
    ids = [s for s, _ in attack_lab.STAGES]
    assert len(attack_lab.ENTRIES) == 5
    for e in attack_lab.ENTRIES:
        assert [s["stage"] for s in e["stages"]] == ids, e["slug"]
        for s in e["stages"]:
            assert s["techniques"] and all(re.fullmatch(r"T\d{4}(\.\d{3})?", t["id"]) for t in s["techniques"])
            assert s["theory"]["how"] and s["theory"]["why_missed"] and s["hunt_hints"]


def test_artifacts_are_sanitized():
    for e in attack_lab.ENTRIES:
        text = _all_text(e)
        for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            addr = ipaddress.ip_address(ip)
            assert any(addr in n for n in DOC_NETS), (e["slug"], ip)  # documentation / private ranges only
        for m in HOST.finditer(text):
            assert m.group(0).lower() in ALLOWED_HOSTS, (e["slug"], m.group(0))  # live-looking domains must be defanged
        assert "eval(" not in text and "IEX" not in text.replace("IEX (New-Object", "")  # no working shells / loaders
        for enc in re.findall(r"-enc\s+(\S+)", text):
            assert enc.endswith("[truncated]") or "…" in enc, (e["slug"], enc)


def test_api_and_operationalize():
    with TestClient(app) as c:
        h = {"X-User": "averma"}
        lst = c.get("/api/attack-lab", headers=h).json()
        assert len(lst["entries"]) == 5 and len(lst["stages"]) == 5
        d = c.get("/api/attack-lab/clickfix-stealc-asyncrat", headers=h).json()
        assert d["stages"][0]["label"] == "Initial Access" and d["radar_threat_id"] is None
        r = c.post("/api/attack-lab/clickfix-stealc-asyncrat/operationalize", headers=h)
        assert r.status_code == 200 and r.json()["threat_id"] == "AL-clickfix-stealc-asyncrat"
        radar = c.get("/api/radar", headers=h).json()
        t = next(x for x in radar["threats"] if x["id"] == "AL-clickfix-stealc-asyncrat")
        m = next(x for x in t["mappings"] if x["workspace_id"] == "acme")
        assert m["sector"]["score"] >= 40 and m["hunt_pack"]["queries"]  # banking is a named target
        assert c.get("/api/attack-lab/clickfix-stealc-asyncrat", headers=h).json()["radar_threat_id"] == t["id"]
        assert c.get("/api/attack-lab/nope", headers=h).status_code == 404
