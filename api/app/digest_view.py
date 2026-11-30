"""Digest page data: clusters from stored feed items (app/feeds.ingest), client impact, overnight auto-research status
and the morning briefing numbers. Pure reads, no network."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from . import digest, sources
from .models import FeedItem, Research, Setting, Workspace
from .radar import TECHNOLOGIES
from .source_registry import classify, tier_of

WINDOW_HOURS = 36
BRIEFING_HOURS = 24


def now() -> datetime:
    return datetime.now(timezone.utc)


def _vendor(vendor_id: str) -> dict:
    return next((v for v in sources.VENDORS if v["id"] == vendor_id),
                {"id": vendor_id, "name": vendor_id, "reliability": "C"})


def articles_from_db(db: Session, since: datetime, until: datetime | None = None) -> list[dict]:
    q = db.query(FeedItem).filter(FeedItem.published >= since)
    if until is not None:
        q = q.filter(FeedItem.published <= until)
    out = []
    for f in q.order_by(FeedItem.published.desc()).limit(2000).all():
        v = _vendor(f.vendor_id)
        pub = f.published if f.published.tzinfo else f.published.replace(tzinfo=timezone.utc)
        out.append({"url": f.url, "title": f.title, "summary": f.summary or "", "published": pub, "publisher": v["name"],
                    "vendor_id": f.vendor_id, "reliability": v["reliability"], "cves": list(f.cves or []),
                    "actors": list(f.actors or []), "malware": list(f.malware or [])})
    return out


def _tech_keywords(t: dict) -> list[str]:
    known = TECHNOLOGIES.get(t.get("tag", ""))
    kws = list(known["keywords"]) if known else [t.get("tag", "").replace("-", " ")]
    return [k.lower() for k in kws if len(k) >= 4]


def client_impacts(cluster: dict, workspaces: list[Workspace]) -> list[dict]:
    """Clients whose inventory names a technology the cluster's articles mention (keyword match on titles/summaries)."""
    text = " ".join(f"{a['title']} {a['summary']}" for a in cluster["articles"]).lower()
    out = []
    for w in workspaces:
        hits = []
        for t in (w.environment or {}).get("tech_stack", []):
            if any(k in text for k in _tech_keywords(t)):
                hits.append({"tag": t.get("tag"), "name": t.get("name") or t.get("tag")})
        if hits:
            out.append({"workspace_id": w.id, "name": w.name, "color": w.color, "matched": hits})
    return out


def _auto_index(db: Session, since: datetime) -> list[Research]:
    rows = db.query(Research).filter(Research.created_at >= since).order_by(Research.created_at.desc()).limit(300).all()
    return [r for r in rows if (r.record or {}).get("auto_research")]


def research_link(cluster: dict, auto: list[Research]) -> dict | None:
    keys = set(cluster["key"])
    for r in auto:
        ar = (r.record or {}).get("auto_research") or {}
        if keys & set(ar.get("cluster_keys") or []):
            rec = r.record or {}
            hunts = [q for q in rec.get("hunts", {}).get("queries", []) if q.get("origin") != "reference"]
            return {"research_id": r.id, "status": r.status, "title": r.title, "at": ar.get("at"), "rule": ar.get("rule_name"),
                    "iocs": len(rec.get("iocs", [])), "hunts": len(hunts), "workspace_ids": r.workspace_ids or [],
                    "tokens": ar.get("tokens")}
    return None


def serialize(c: dict, impacts: list[dict], link: dict | None) -> dict:
    return {
        "id": c["id"], "title": c["title"], "label": c["label"], "summary": c["summary"], "score": c["score"], "why": c["why"],
        "grouped_by": c["grouped_by"], "cves": c["cves"], "actors": c["actors"], "malware": c["malware"],
        "source_count": len(c["articles"]), "independent_vendors": c["independent_vendors"], "government": c["government"],
        "kev": c["kev"], "first_seen": c["first_seen"].isoformat(), "newest": c["newest"].isoformat(),
        "verified": any(tier_of(a["vendor_id"]) == "tier1_verified" for a in c["articles"]),
        "sources": [{"id": f"S{i}", "url": a["url"], "title": a["title"], "publisher": a["publisher"], "vendor_id": a["vendor_id"],
                     "tier": tier_of(a["vendor_id"]), "code": classify(a["url"], next((v for v in sources.VENDORS if v["id"] == a["vendor_id"]), None))["code"],
                     "published": a["published"].isoformat(), "reliability": a["reliability"],
                     "government": a["vendor_id"] in digest.GOV_VENDORS or a["reliability"] == "A"}
                    for i, a in enumerate(c["articles"], 1)],
        "impacts": impacts, "auto_research": link, "keys": c["key"],
    }


def build(db: Session, hours: int = WINDOW_HOURS, at: datetime | None = None) -> list[dict]:
    """Ranked, serialized DigestClusters for the last `hours`."""
    at = at or now()
    clusters = digest.cluster(articles_from_db(db, at - timedelta(hours=hours), at), at)
    workspaces = db.query(Workspace).order_by(Workspace.name).all()
    auto = _auto_index(db, at - timedelta(days=7))
    return [serialize(c, client_impacts(c, workspaces), research_link(c, auto)) for c in clusters]


def page(db: Session, hours: int = WINDOW_HOURS, at: datetime | None = None) -> dict:
    at = at or now()
    clusters = build(db, hours, at)
    day_since = at - timedelta(hours=BRIEFING_HOURS)
    day_articles = db.query(FeedItem).filter(FeedItem.published >= day_since, FeedItem.published <= at).count()
    day_clusters = [c for c in clusters if c["newest"] >= day_since.isoformat()]
    overnight = [r for r in _auto_index(db, day_since)]
    impact_counts: dict[str, dict] = {}
    for c in day_clusters:
        for i in c["impacts"]:
            e = impact_counts.setdefault(i["workspace_id"], {"workspace_id": i["workspace_id"], "name": i["name"], "threats": 0})
            e["threats"] += 1
    ingest = (db.get(Setting, "feed_ingest") or Setting(value={})).value or {}
    return {
        "generated_at": at.isoformat(), "window_hours": hours, "clusters": clusters,
        "briefing": {"hours": BRIEFING_HOURS, "articles": day_articles, "clusters": len(day_clusters),
                     "multi_source": sum(1 for c in day_clusters if c["source_count"] > 1),
                     "auto_researched": len(overnight),
                     "auto_research_ids": [r.id for r in overnight],
                     "impacts": sorted(impact_counts.values(), key=lambda x: -x["threats"])},
        "ingest": ingest,
    }
