"""Attack Lab stage-scoped detections: every stage hunts its own behaviour in 12 dialects, no entry-level static queries."""

from fastapi.testclient import TestClient

from app import attack_lab, attack_lab_detections as ald, precision
from app.attack_lab_archetypes import ARCHETYPES, STAGE_IDS
from app.main import app


def test_every_archetype_stage_has_detections_or_an_honest_note():
    for arch in ARCHETYPES:
        for stage in STAGE_IDS:
            dets, note = ald.for_stage(arch, stage)
            assert dets or note, (arch, stage)
            assert len({d["id"] for d in dets}) == len(dets)
            for d in dets:
                assert d["techniques"] and d["logic"] and d["fp_notes"], (arch, stage, d["title"])
                assert any(c.get("anchor") for c in d["spec"]["conditions"]) or len(d["spec"]["conditions"]) == 1, d["title"]


def test_curated_entries_render_stage_detections_lint_clean():
    seen = 0
    for e in attack_lab.ENTRIES:
        assert "hunt_queries" not in e, e["slug"]  # generic entry-level queries are gone
        d = attack_lab.detail(e)
        assert [s["stage"] for s in d["stages"]] == STAGE_IDS
        for s in d["stages"]:
            assert s["detections"] or s["detection_note"], (e["slug"], s["stage"])
            for det in s["detections"]:
                assert set(det["queries"]) == set(precision.DIALECTS)
                for p, q in det["queries"].items():
                    for k in ("broad", "strict"):
                        if q[k]:
                            assert q[k]["lint"] == [], (e["slug"], s["stage"], det["id"], p, k, q[k]["lint"])
                            seen += 1
                assert det["queries"]["s1ql"]["strict"] is None or "event.type" in det["queries"]["s1ql"]["strict"]["body"]
    assert seen > 500


def test_stages_hunt_different_behaviour():
    d = attack_lab.detail(attack_lab.BY_SLUG["clickfix-stealc-asyncrat"])
    titles = {s["stage"]: [x["title"] for x in s["detections"]] for s in d["stages"]}
    assert any("RunMRU" in t for t in titles["initial_access"])
    assert any("mshta" in t for t in titles["execution_evasion"])
    assert any("Run-key" in t for t in titles["persistence_privesc"])
    assert len({tuple(v) for v in titles.values()}) == len(titles)  # no stage repeats another's queries


def test_stage_override_wins():
    e = {"archetype": "web_app_rce", "stages": [{"stage": "initial_access", "detections": [
        {"title": "Custom", "techniques": ["T1190"], "spec": {"category": "web", "conditions": [
            {"field": "url_path", "op": "endswith", "values": ["/vuln.do"]}]}}]}]}
    dets, note = attack_lab.render_stage(e, e["stages"][0])
    assert [x["title"] for x in dets] == ["Custom"] and note is None


def test_radar_queries_come_from_stage_detections():
    qs = attack_lab.radar_queries(attack_lab.BY_SLUG["partial-encryption-ransomware"])
    assert {q["stage"] for q in qs} == set(STAGE_IDS)
    spl = [q for q in qs if q["language"] == "spl"]
    assert spl and all(q["body"].startswith("{src:") for q in spl)
    assert {q["language"] for q in qs} == {"spl", "kql", "aql", "sigma"}


def test_mobile_archetype_stages_explain_why_no_query():
    d = attack_lab.detail(attack_lab.BY_SLUG["nfc-relay-banking-trojan"])
    assert all(not s["detections"] and "Mobile Threat Defense" in s["detection_note"] for s in d["stages"])


def test_api_detail_carries_stage_detections():
    with TestClient(app) as c:
        r = c.get("/api/attack-lab/clickfix-stealc-asyncrat", headers={"X-User": "averma"}).json()
        s1 = r["stages"][0]
        assert s1["detections"][0]["id"] == "S1-D1" and s1["detections"][0]["queries"]["s1ql"]["strict"]
