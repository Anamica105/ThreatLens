"""Precision Query Engine: 12 dialects from one Sigma-canonical spec, Broad / Strict variants, S1QL 2.0 fields, gotchas."""

import re

from fastapi.testclient import TestClient

from app import detection, precision, sigma_backends
from app.main import app

SPEC = {"category": "process_creation", "conditions": [
    {"field": "grandparent_image", "op": "endswith", "values": ["\\w3wp.exe"]},
    {"field": "image", "op": "endswith", "values": ["\\powershell.exe", "\\pwsh.exe"]},
    {"field": "command_line", "op": "contains", "values": ["-enc", "-EncodedCommand"]},
    {"field": "command_line", "op": "contains", "values": ["healthcheck"], "negate": True},
]}
S1QL_V2_FIELD = re.compile(r"\b(?:src|tgt)\.process\.[a-z.]+|\bevent\.type\b")


def _det(spec=SPEC, platforms=None):
    return precision.build({"id": "DO-9", "title": "IIS worker grandparent of encoded PowerShell", "spec": spec,
                            "techniques": ["T1505.003", "T1059.001"], "fp_notes": "Admin scripts"}, platforms, 14)


def test_twelve_dialects_render_and_lint_clean():
    det = _det()
    assert set(det["queries"]) == set(precision.DIALECTS) and len(precision.DIALECTS) == 12
    for p, q in det["queries"].items():
        assert q["broad"] and q["strict"], p
        assert q["broad"]["lint"] == [] and q["strict"]["lint"] == [], (p, q["strict"]["lint"])
        assert q["gotchas"][0]["kind"] == "log_source"
        assert any(g["kind"] == "prerequisite" and "Audit Process Creation" in g["text"] for g in q["gotchas"])
    assert all(p in detection.PLATFORM_IDS for p in precision.DIALECTS)


def test_broad_drops_narrowing_conditions_and_exclusions():
    det = _det()
    assert "command line" not in det["broad_summary"] and "NOT command line contains healthcheck" in det["strict_summary"]
    assert not det["same"]
    sigma_strict, sigma_broad = det["queries"]["sigma"]["strict"]["body"], det["queries"]["sigma"]["broad"]["body"]
    assert "filter_1:" in sigma_strict and "condition: selection and not 1 of filter_*" in sigma_strict
    assert "filter_" not in sigma_broad and "CommandLine" not in sigma_broad
    for body in (sigma_strict, sigma_broad):
        sigma_backends.parse(body)  # valid for pySigma
    # explicit anchors win over the heuristic
    anchored = {**SPEC, "conditions": [{**SPEC["conditions"][2], "anchor": True}, *SPEC["conditions"][:2]]}
    assert precision.variants(anchored)["broad"]["conditions"] == [{**SPEC["conditions"][2], "anchor": True}]


def test_exclusions_render_as_not_in_every_dialect():
    det = _det()
    neg = {"spl": "NOT ", "kql_sentinel": "not(", "kql_defender": "not(", "cql": "NOT (", "s1ql": "not (", "aql": "NOT (",
           "eql": "not (", "esql": "not ", "xql": "not (", "yaral": "not (", "sumo": "!("}
    for p, token in neg.items():
        strict = det["queries"][p]["strict"]["body"]
        assert token in strict and "healthcheck" in strict.lower(), p
        assert "healthcheck" not in det["queries"][p]["broad"]["body"].lower(), p


def test_s1ql_is_strictly_2_0():
    det = _det()
    for k in ("broad", "strict"):
        body = det["queries"]["s1ql"][k]["body"]
        assert not detection.S1QL_V1.search(body), body
        fields = set(re.findall(r"\b[a-z]+\.[a-z.]+\b(?= (?:contains|in):anycase)", body))
        assert fields <= {"src.process.parent.image.path", "tgt.process.image.path", "tgt.process.cmdline", "src.process.image.path"}, fields
        assert body.startswith("event.type = 'Process Creation'")
        assert "endswith" not in body and "startswith" not in body  # not 2.0 operators
    assert 'src.process.parent.image.path contains:anycase ("\\\\w3wp.exe")' in det["queries"]["s1ql"]["broad"]["body"]
    # 1.0 syntax is a lint error
    assert detection.lint("s1ql", "EventType = 'Process Creation' AND TgtProcCmdLine ContainsCIS 'whoami'")
    # a bare name against a full-path field is anchored on the path separator
    q = detection.translate({"category": "process_creation", "conditions": [{"field": "image", "op": "equals", "values": ["rundll32.exe"]}]}, "s1ql")
    assert 'tgt.process.image.path contains:anycase ("\\\\rundll32.exe")' in q


def test_unmappable_fields_are_dropped_with_a_note_never_silently():
    q = _det(platforms=["kql_sentinel", "aql"])["queries"]
    assert q["kql_sentinel"]["broad"] and any("grandparent image is not available" in g["text"] for g in q["kql_sentinel"]["gotchas"])
    assert any("not enforced" in g["text"] for g in q["aql"]["gotchas"])
    web = _det({"category": "web", "conditions": [{"field": "url_path", "op": "endswith", "values": ["/ToolPane.aspx"]}]}, ["s1ql", "spl"])
    assert web["queries"]["s1ql"]["broad"] is None and web["queries"]["s1ql"]["unsupported"]
    assert web["queries"]["spl"]["broad"]


def test_s1ql_unverified_fields_are_flagged():
    dns = _det({"category": "dns", "conditions": [{"field": "domain", "op": "equals", "values": ["evil.example"]}]}, ["s1ql"])
    assert any(g["kind"] == "verify" and "event.dns.request" in g["text"] for g in dns["queries"]["s1ql"]["gotchas"])
    assert not any(g["kind"] == "verify" for g in _det(platforms=["s1ql"])["queries"]["s1ql"]["gotchas"])


def test_eql_and_sumo_shapes():
    q = _det(platforms=["eql", "sumo"])["queries"]
    assert q["eql"]["strict"]["body"].startswith('process where event.type == "start"')
    assert "| where" not in q["eql"]["strict"]["body"]
    assert q["sumo"]["strict"]["body"].startswith("_sourceCategory=")
    assert detection.lint("eql", "FROM logs | WHERE x") and detection.lint("sumo", "DeviceProcessEvents | project x")


def test_registry_category_renders_everywhere_it_has_telemetry():
    det = _det({"category": "registry", "conditions": [
        {"field": "target_object", "op": "contains", "values": ["\\CurrentVersion\\Run"]},
        {"field": "details", "op": "contains", "values": ["\\AppData\\"]}]})
    for p, q in det["queries"].items():
        assert q["strict"] and q["strict"]["lint"] == [], p
    assert "registry_set" in det["queries"]["sigma"]["strict"]["body"]


def test_render_api():
    with TestClient(app) as c:
        r = c.post("/api/detections/render", json={"title": "t", "spec": SPEC, "platforms": ["s1ql", "sigma"]}, headers={"X-User": "averma"})
        assert r.status_code == 200 and set(r.json()["queries"]) == {"s1ql", "sigma"}
        assert c.post("/api/detections/render", json={"spec": SPEC, "platforms": ["nope"]}, headers={"X-User": "averma"}).status_code == 422
        assert c.post("/api/detections/render", json={"spec": {**SPEC, "category": "x"}}, headers={"X-User": "averma"}).status_code == 422
        assert c.get("/api/research/TR-NOPE/detections", headers={"X-User": "averma"}).status_code == 404
