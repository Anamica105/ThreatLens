"""Dashboard Command Center: cross-module aggregation, workspace scoping and never-blank fallbacks."""

from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.main import app
from app.models import Workspace
from app.sectors import SECTOR_PROFILES

H = {"X-User": "averma"}


def _get(c, ws=None):
    r = c.get("/api/dashboard/command-center" + (f"?ws={ws}" if ws else ""), headers=H)
    assert r.status_code == 200, r.text
    return r.json()


def test_all_workspaces_payload_shape():
    with TestClient(app) as c:
        b = _get(c)
        assert b["scope"]["ws"] is None
        p = b["pulse"]
        for k in ("sector_threats", "digest", "queue", "arsenal"):
            assert len(p[k]["spark"]) == 14
        assert p["arsenal"]["dialects"] == 12 and p["arsenal"]["stage_detections"] > 0
        assert p["arsenal"]["compiled_rules"] >= p["arsenal"]["stage_detections"] * 12  # library + stage detections: never 0
        assert 0 < len(b["threats"]) <= 5
        assert b["featured"] and len(b["featured"]["stages"]) == 5
        assert [t["code"] for t in b["readiness"]["trust"]] == ["A1", "A2", "B2", "C3", "D4"]
        assert {t["id"] for t in b["readiness"]["tools"]} == {"spl", "kql_sentinel", "s1ql", "cql", "aql", "sigma"}
        cells = [x for t in b["heatmap"] for x in t["techniques"]]
        assert cells and all({"research", "attack_lab", "queries", "score"} <= set(x) for x in cells)


def test_workspace_scope_blends_sector_actors():
    with TestClient(app) as c:
        with SessionLocal() as db:
            w = next(x for x in db.query(Workspace).all() if x.sector in SECTOR_PROFILES)
            wid, sector = w.id, w.sector
        b = _get(c, wid)
        assert b["scope"]["ws"] == wid and b["scope"]["sectors"] == [sector]
        assert b["scope"]["label"] == SECTOR_PROFILES[sector]["label"]
        profile = {a["name"] for a in SECTOR_PROFILES[sector]["actors"]}
        names = {a["name"] for a in b["adversaries"]["actors"]}
        assert names & profile  # the sector's own adversaries always appear
        assert all(a["basis"] in ("client", "sector") for a in b["adversaries"]["actors"])
        # per-client queue counts never exceed the all-workspace ones
        allq = _get(c)["pulse"]["queue"]
        assert b["pulse"]["queue"]["pending_hunts"] <= allq["pending_hunts"]


def test_unknown_workspace_still_renders_from_global_intel():
    with TestClient(app) as c:
        b = _get(c, "no-such-client")
        assert b["threats"] == [] and b["pulse"]["arsenal"]["compiled_rules"] > 0 and b["featured"]
