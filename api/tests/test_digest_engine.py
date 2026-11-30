"""Digest engine: headline clustering, resilient feed fetching + health, ingestion, briefing, overnight auto-research."""

import json
from datetime import datetime, timedelta, timezone

import feedparser
import httpx
import pytest
from fastapi.testclient import TestClient

from app import autorun, digest, digest_view, feeds, sources
from app.config import get_settings
from app.db import SessionLocal
from app.main import app
from app.models import AutoRunRule, FeedItem, Research, Run, Setting
from app.pipeline import runner

AT = datetime(2026, 11, 29, 5, 30, tzinfo=timezone.utc)


def _a(title, url, hours, vendor="microsoft", cves=(), actors=(), malware=(), summary="", rel="B", pub=None):
    return {"url": url, "title": title, "summary": summary, "published": AT - timedelta(hours=hours), "publisher": pub or vendor,
            "vendor_id": vendor, "reliability": rel, "cves": list(cves), "actors": list(actors), "malware": list(malware)}


# ------------------------------------------------------------------ clustering


def test_cve_rule_groups_and_government_sources_rank_first():
    arts = [
        _a("Ivanti flaw exploited", "https://a.example/1", 3, "unit42", cves=["CVE-2026-123633"]),
        _a("Patch now: CVE-2026-123633", "https://b.example/2", 5, "talos", cves=["CVE-2026-123633"]),
        _a("CISA adds CVE-2026-123633 to KEV", "https://nvd.nist.gov/vuln/detail/CVE-2026-123633", 6, "cisa_kev",
           cves=["CVE-2026-123633"], rel="A", pub="CISA KEV"),
        _a("Unrelated phishing roundup", "https://c.example/3", 2, "proofpoint"),
    ]
    out = digest.cluster(arts, AT)
    top = out[0]
    assert len(top["articles"]) == 3 and top["independent_vendors"] == 3
    assert top["kev"] and "CISA KEV" in top["government"] and "government advisory" in top["why"]
    assert top["title"] != arts[2]["title"]  # a vendor headline, not the generated KEV title
    assert "shared CVE-2026-123633" in top["grouped_by"]
    assert top["id"].startswith("DC-") and len(out) == 2


def test_actor_rule_needs_similarity_and_48h_window():
    a = _a("Lazarus deploys new RAT against crypto exchanges", "https://a.example/l1", 2, "unit42", actors=["Lazarus"])
    b = _a("Lazarus RAT hits crypto exchanges", "https://b.example/l2", 20, "talos", actors=["Lazarus"])
    c = _a("Lazarus: annual retrospective of North Korean operations", "https://c.example/l3", 10, "eset", actors=["Lazarus"])
    d = _a("Lazarus deploys new RAT against crypto exchanges again", "https://d.example/l4", 80, "rapid7", actors=["Lazarus"])
    assert digest.similarity(a, b) >= digest.SIM_THRESHOLD > digest.similarity(a, c)
    out = digest.cluster([a, b, c, d], AT)
    grouped = next(x for x in out if len(x["articles"]) > 1)
    assert {x["url"] for x in grouped["articles"]} == {a["url"], b["url"]}  # c too dissimilar, d > 48 h from both
    assert any(r.startswith("Lazarus + ") for r in grouped["grouped_by"])


def test_summary_is_two_sentences_from_different_publishers():
    arts = [_a("X exploited", "https://a.example/s1", 1, "unit42", cves=["CVE-2026-1111"],
               summary="Attackers exploit an auth bypass in X Gateway to run code. Patch released."),
            _a("X Gateway bug", "https://b.example/s2", 2, "talos", cves=["CVE-2026-1111"],
               summary="Talos observed ransomware operators chaining the flaw with credential theft across healthcare.")]
    s = digest.cluster(arts, AT)[0]["summary"]
    # Lead = earliest article of the most reliable tier (Talos here); second sentence = the other publisher's novel lead.
    assert s.startswith("Talos observed") and s.endswith("to run code.") and "Patch released" not in s


# ------------------------------------------------------------------ resilient fetching


RSS = (b'<?xml version="1.0"?><rss version="2.0"><channel><title>x</title><item><title>Hello CVE-2026-2222</title>'
       b'<link>https://v.example/p1</link><pubDate>Sat, 28 Nov 2026 10:00:00 +0000</pubDate></item></channel></rss>')


def _resp(code, body=b"", headers=None, url="https://v.example/feed"):
    return httpx.Response(code, content=body, headers=headers or {}, request=httpx.Request("GET", url))


@pytest.fixture()
def data_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(get_settings(), "data_dir", tmp_path)
    return tmp_path


def test_retry_rotates_user_agent_then_conditional_304(data_dir):
    v = {"id": "t1", "name": "T", "feed": "https://v.example/feed", "reliability": "B"}
    seen, answers = [], [_resp(403), _resp(200, RSS, {"etag": '"abc"', "last-modified": "Sat, 28 Nov 2026 10:00:00 GMT"})]

    def get(url, headers):
        seen.append(headers)
        return answers.pop(0)

    feed, info = feeds.fetch_vendor(v, get=get, sleep=lambda s: None)
    assert len(feed.entries) == 1 and info["served_from"] == "network"
    assert seen[0]["User-Agent"] != seen[1]["User-Agent"]  # rotated on retry
    assert [a["result"] for a in info["attempts"]] == ["http_403", "ok"]
    # Second pull sends validators and serves the cached body on 304.
    seen.clear()
    feed2, info2 = feeds.fetch_vendor(v, {"validators": info["validators"]}, get=lambda u, h: (seen.append(h), _resp(304))[1], sleep=lambda s: None)
    assert seen[0]["If-None-Match"] == '"abc"' and seen[0]["If-Modified-Since"]
    assert info2["served_from"] == "not_modified" and len(feed2.entries) == 1


def test_fallback_url_and_stale_cache_and_failure(data_dir):
    v = {"id": "t2", "name": "T2", "feed": "https://v.example/old", "feed_fallbacks": ["https://v.example/new"], "reliability": "B"}
    calls = []

    def get(url, headers):
        calls.append(url)
        return _resp(404, b"nope", url=url) if url.endswith("old") else _resp(200, RSS, url=url)

    feed, info = feeds.fetch_vendor(v, get=get, sleep=lambda s: None)
    assert info["used_fallback"] and info["url_used"].endswith("new") and calls.count("https://v.example/old") == 1  # 404: no retry
    # Everything down now: served from the stale cache, status degraded.
    feed, info = feeds.fetch_vendor(v, get=lambda u, h: _resp(503, url=u), sleep=lambda s: None)
    assert info["served_from"] == "stale_cache" and info["error_kind"] == "http_503"
    health = {}
    feeds._record(health, v, True, info, AT)
    assert health["t2"]["status"] == "degraded"
    # No cache at all: FeedFailure with the classified reason, status failing.
    v3 = {"id": "t3", "name": "T3", "feed": "https://v.example/x", "reliability": "B"}
    with pytest.raises(feeds.FeedFailure) as e:
        feeds.fetch_vendor(v3, get=lambda u, h: _resp(403, url=u), sleep=lambda s: None)
    assert e.value.kind == "http_403"
    feeds._record(health, v3, False, {"error_kind": "http_403", "error": "HTTP 403"}, AT)
    assert health["t3"]["status"] == "failing"


def test_dns_failure_is_not_reported_as_ssrf_block(monkeypatch):
    def boom(*a, **k):
        raise OSError("getaddrinfo failed")
    monkeypatch.setattr(feeds.socket, "getaddrinfo", boom)
    f = feeds._classify(sources.BlockedAddress("Blocked non-public address feeds.example"), "https://feeds.example/rss")
    assert f.kind == "dns"


def test_kev_json_becomes_feed_entries():
    body = json.dumps({"vulnerabilities": [
        {"cveID": "CVE-2026-123903", "vendorProject": "VMware", "product": "vCenter Server", "vulnerabilityName": "VMware vCenter heap overflow",
         "dateAdded": "2026-11-25", "shortDescription": "Heap overflow.", "requiredAction": "Patch.", "dueDate": "2026-12-16",
         "knownRansomwareCampaignUse": "Known"},
        {"cveID": "CVE-2019-0001", "dateAdded": "2019-01-01"}]}).encode()
    f = feeds.kev_to_feed(body, at=AT)
    assert len(f.entries) == 1
    e = f.entries[0]
    assert "CVE-2026-123903" in e.title and e.link.endswith("CVE-2026-123903") and e.published_parsed[:3] == (2026, 11, 25)


# ------------------------------------------------------------------ ingestion, page, briefing


def _feed(items):
    rows = "".join(f"<item><title>{t}</title><link>{u}</link><description>{d}</description>"
                   f"<pubDate>{(AT - timedelta(hours=h)).strftime('%a, %d %b %Y %H:%M:%S +0000')}</pubDate></item>" for t, u, d, h in items)
    return feedparser.parse(f'<?xml version="1.0"?><rss version="2.0"><channel><title>x</title>{rows}</channel></rss>')


def _pulled():
    v = {x["id"]: x for x in sources.VENDORS}
    return [
        (v["unit42"], _feed([("VMware vCenter CVE-2026-123903 exploited in the wild", "https://unit42.example/vc", "Unauthenticated RCE in vCenter.", 4)]), None),
        (v["talos"], _feed([("vCenter heap overflow CVE-2026-123903 analysis", "https://talos.example/vc", "Talos details the DCERPC bug.", 6)]), None),
        (v["ncsc"], _feed([("NCSC alert: CVE-2026-123903 in vCenter", "https://ncsc.example/vc", "Patch vCenter now.", 8)]), None),
        (v["rapid7"], _feed([("Drupal core RCE CVE-2026-136716", "https://rapid7.example/drupal", "Drupal form API bug.", 10)]), None),
        (v["sophos"], None, feeds.FeedFailure("http_403", "HTTP 403")),
    ]


@pytest.fixture()
def fresh_items():
    with TestClient(app):
        pass
    with SessionLocal() as db:
        db.query(FeedItem).delete()
        for k in (autorun.STATE_KEY, feeds.INGEST_KEY):
            row = db.get(Setting, k)
            if row:
                db.delete(row)
        db.query(AutoRunRule).delete()
        for r in db.query(Research).all():
            if (r.record or {}).get("auto_research"):
                db.delete(r)
        db.commit()
    feeds.ingest(pulled=_pulled(), at=AT)
    yield
    with SessionLocal() as db:  # keep the shared test database clean for other modules
        for r in db.query(Research).all():
            if (r.record or {}).get("auto_research"):
                db.delete(r)
        db.query(AutoRunRule).delete()
        db.query(FeedItem).delete()
        db.commit()


def test_ingest_page_and_briefing(fresh_items):
    with SessionLocal() as db:
        assert db.query(FeedItem).count() == 4
        p = digest_view.page(db, at=AT)
    top = p["clusters"][0]
    assert top["cves"] == ["CVE-2026-123903"] and top["source_count"] == 3 and top["government"] == ["NCSC (UK)"]
    assert [s["id"] for s in top["sources"]] == ["S1", "S2", "S3"] and top["sources"][0]["publisher"] == "NCSC (UK)"
    names = {i["name"] for i in top["impacts"]}
    assert {"Acme Bank", "Contoso Energy"} <= names  # both inventories run vCenter
    drupal = next(c for c in p["clusters"] if "CVE-2026-136716" in c["cves"])
    assert {i["name"] for i in drupal["impacts"]} == {"Contoso Energy"}
    b = p["briefing"]
    assert b["articles"] == 4 and b["clusters"] == 2 and b["multi_source"] == 1
    assert next(x for x in b["impacts"] if x["name"] == "Contoso Energy")["threats"] == 2


def test_discovery_keeps_every_seed_url(monkeypatch):
    monkeypatch.setattr(sources, "pull_feeds", lambda vendors: [])
    seeds = [f"https://s{i}.example/post" for i in range(8)]
    out = sources.discover({"cves": [], "actors": [], "malware": [], "keywords": []}, seeds, None, False, "quick")
    assert [c["url"] for c in out] == seeds  # quick depth is 5 sources, but all 8 cluster sources survive in order


# ------------------------------------------------------------------ overnight auto-research


def _fake_execute(tokens):
    def run(run_id):
        with SessionLocal() as db:
            run = db.get(Run, run_id)
            r = db.get(Research, run.research_id)
            q = {"type": "ioa", "title": "Hunt", "body": "x", "status": "draft", "origin": "generated"}
            r.record = {"title": r.title, "iocs": [{"type": "ipv4", "value": "203.0.113.9", "verdict": "unknown", "source_ids": ["S1"]}],
                        "hunts": {"queries": [{**q, "id": "Q1", "platform": "spl"}, {**q, "id": "Q2", "platform": "sigma"}]}, "tags": []}
            r.status = "draft"
            run.status, run.cost_tokens = "done", tokens
            db.commit()
    return run


def _rule(**kw):
    base = dict(id="AR-test", name="Overnight high priority", enabled=True, conditions={"min_sources": 3, "client_tech_match": True},
                workspace_ids=[], depth="quick", schedule_utc="05:30", max_runs_per_night=5, max_tokens_per_run=600_000,
                daily_token_ceiling=2_000_000, created_by="skapoor")
    base.update(kw)
    with SessionLocal() as db:
        db.add(AutoRunRule(**base))
        db.commit()


def test_autorun_researches_in_review_with_caps(fresh_items):
    _rule(max_runs_per_night=1)
    res = autorun.run_rule("AR-test", at=AT, refresh=False, execute=_fake_execute(250_000))
    assert res["candidates"] == 2 and len(res["started"]) == 1 and res["paused"].startswith("Nightly run cap")
    rid = res["started"][0]["research_id"]
    with SessionLocal() as db:
        r = db.get(Research, rid)
        run = db.query(Run).filter_by(research_id=rid).first()
        assert r.status == "in_review"  # never published automatically
        assert r.record["auto_research"]["rule_name"] == "Overnight high priority" and "auto-overnight" in r.record["tags"]
        assert run.config["max_tokens"] == 600_000 and run.config["enforce_budget"] is True
        assert len(run.config["seed_urls"]) == 3  # every cluster source goes to Stage 2
        p = digest_view.page(db, at=AT)
    link = p["clusters"][0]["auto_research"]
    assert link["research_id"] == rid and link["iocs"] == 1 and link["hunts"] == 2
    # Same night again: the cap holds and the researched cluster is skipped.
    again = autorun.run_rule("AR-test", at=AT, refresh=False, execute=_fake_execute(1))
    assert again["started"] == [] and again["runs_tonight"] == 1


def test_autorun_pauses_at_daily_token_ceiling(fresh_items):
    _rule(conditions={"client_tech_match": True}, max_tokens_per_run=100_000, daily_token_ceiling=100_000)
    res = autorun.run_rule("AR-test", at=AT, refresh=False, execute=_fake_execute(100_000))
    assert len(res["started"]) == 1 and res["paused"].startswith("Daily token ceiling")


def test_run_budget_override_is_enforced():
    b = runner.budget_state("quick", 60, 700_000, override={"max_tokens": 600_000, "enforce_budget": True})
    assert b["max_tokens"] == 600_000 and b["state"] == "over" and b["enforced"]


def test_automation_api_is_lead_only_and_validated():
    with TestClient(app) as c:
        body = {"name": "KEV overnight", "conditions": {"kev_addition": True}, "schedule_utc": "05:30"}
        assert c.post("/api/automation/rules", json=body, headers={"X-User": "averma"}).status_code == 403
        assert c.post("/api/automation/rules", json={**body, "conditions": {}}, headers={"X-User": "skapoor"}).status_code == 422
        assert c.post("/api/automation/rules", json={**body, "schedule_utc": "25:00"}, headers={"X-User": "skapoor"}).status_code == 422
        r = c.post("/api/automation/rules", json=body, headers={"X-User": "skapoor"})
        assert r.status_code == 200 and r.json()["max_runs_per_night"] == 5
        rid = r.json()["id"]
        assert any(x["id"] == rid for x in c.get("/api/automation/rules", headers={"X-User": "averma"}).json()["rules"])
        assert c.delete(f"/api/automation/rules/{rid}", headers={"X-User": "skapoor"}).status_code == 204
        h = c.get("/api/feeds/health", headers={"X-User": "averma"}).json()
        assert any(f["vendor_id"] == "cisa_kev" for f in h["feeds"])


def test_kev_entry_keeps_only_its_own_cve(fresh_items):
    body = json.dumps({"vulnerabilities": [
        {"cveID": "CVE-2026-129243", "vendorProject": "OSGeo", "product": "GeoServer", "dateAdded": "2026-11-27",
         "shortDescription": "Incorrect authorization; chained with CVE-2026-120705 in the wild."}]}).encode()
    v = {x["id"]: x for x in sources.VENDORS}["cisa_kev"]
    feeds.ingest(pulled=[(v, feeds.kev_to_feed(body, at=AT), None)], at=AT)
    with SessionLocal() as db:
        row = db.query(FeedItem).filter(FeedItem.vendor_id == "cisa_kev").one()
    assert row.cves == ["CVE-2026-129243"]
