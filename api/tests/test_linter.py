"""Query linter: positions for broken syntax, Sigma structure, and no false positives on ThreatLens' own queries."""

from fastapi.testclient import TestClient

from app import attack_lab, radar
from app.db import SessionLocal
from app.detection import lint_issues
from app.main import app
from app.models import Research

LANG = {"spl": "spl", "kql": "kql_sentinel", "sigma": "sigma", "aql": "aql"}


def _errors(platform, body):
    return [i for i in lint_issues(platform, body) if i["severity"] == "error"]


def test_broken_syntax_is_located():
    assert _errors("spl", 'index=x sourcetype="a | stats count')[0] == {
        "severity": "error", "message": "Unterminated double quote", "line": 1, "column": 20}
    assert _errors("spl", "index=x | stats count by host |")[0]["message"] == "Query ends with a pipe"
    assert _errors("spl", "index=x | | stats count")[0]["message"] == "Empty pipe segment ( | | )"
    assert _errors("spl", "index=x a=b || c=d")[0]["message"] == "|| is not valid SPL; use OR"
    e = _errors("kql_sentinel", "DeviceProcessEvents\n| where (A == 1\n| take 10")[0]
    assert (e["message"], e["line"], e["column"]) == ("'(' is never closed", 2, 9)
    assert _errors("aql", "SELECT * FROM events WHERE x = 'a")[0]["message"] == "Unterminated single quote"
    assert _errors("spl", 'index=x process="don\'t" | eval a=if(b,1,0)') == []  # apostrophes in words are text


def test_sigma_structure():
    ok = "title: x\nlogsource:\n  product: windows\ndetection:\n  selection:\n    A: 1\n  filter_x:\n    B: 2\n  condition: selection and not filter_*"
    assert _errors("sigma", ok) == []
    assert "undefined selection 'sel2'" in _errors("sigma", ok.replace("condition: selection", "condition: sel2"))[0]["message"]
    bad = _errors("sigma", "title: x\n  bad: [\ndetection: y")
    assert bad[0]["message"].startswith("Invalid YAML") and bad[0]["line"] == 2 and len(bad) == 1


def _render_all(body: str) -> str:
    return radar._placeholder_render(body, "spl", ["x"])


def test_threatlens_own_queries_pass():
    seen = 0
    for t in radar.THREATS:
        for q in radar._with_extras(t["id"], t["detail"])["queries"]:
            assert _errors(LANG[q["language"]], _render_all(q["body"])) == [], (t["id"], q["id"])
            seen += 1
    for e in attack_lab.ENTRIES:
        for q in attack_lab.radar_queries(e):  # stage-scoped detections as Threat Radar queries
            assert _errors(LANG[q["language"]], _render_all(q["body"])) == [], (e["slug"], q["title"])
            seen += 1
    with TestClient(app), SessionLocal() as db:
        for r in db.query(Research).all():
            for q in (r.record or {}).get("hunts", {}).get("queries", []):
                if q.get("platform") in ("spl", "kql_sentinel", "kql_defender", "sigma", "aql"):
                    assert _errors(q["platform"], q.get("body", "")) == [], (r.id, q.get("id"), q["platform"])
                    seen += 1
    assert seen > 30


def test_lint_api():
    with TestClient(app) as c:
        r = c.post("/api/lint", json={"platform": "spl", "body": "index=x | "}, headers={"X-User": "averma"}).json()
        assert r["ok"] is False and r["issues"][0]["message"] == "Query ends with a pipe"
        assert c.post("/api/lint", json={"platform": "nope", "body": "x"}, headers={"X-User": "averma"}).status_code == 422
