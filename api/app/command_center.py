"""SOC Threat Operations Command Center (the Dashboard): one cache-only read across Threat Radar, Digest, Research,
Attack Lab, the libraries and sector profiles.

Scope: `ws` = one workspace (its research, results, radar mappings and sector) or None / "all" (every client).
Where a workspace has little history, cards blend in global library and sector-profile intelligence and say so with a
`basis` field ("client" | "sector" | "global"), so nothing is passed off as client data. No network calls: EPSS comes
from the enrichment cache only.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from . import attack, attack_lab, digest_view, radar
from .models import Actor, AttackLabEntry, FeedItem, Ioc, MalwareTool, Query, Research, Result, Setting, Workspace
from .sectors import SECTOR_PROFILES

SPARK_DAYS = 14
EXPLOITED = {"cisa_kev", "zero_day", "active_exploit"}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _aware(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _spark(dates: list[datetime | None], now: datetime) -> list[int]:
    start = (now - timedelta(days=SPARK_DAYS - 1)).date()
    out = [0] * SPARK_DAYS
    for d in dates:
        d = _aware(d)
        if d is None:
            continue
        i = (d.date() - start).days
        if 0 <= i < SPARK_DAYS:
            out[i] += 1
    return out


def _epss(db: Session, cves: list[str]) -> dict | None:
    from .vulns import _cache_get

    for c in cves:
        cached, _ = _cache_get(db, f"epss:{c}")
        if cached and cached.get("score"):
            return {**cached["score"], "cve": c}
    return None


def _threats(db: Session, ws: str | None, workspaces: list[Workspace]) -> list[dict]:
    """Radar threats with the mapping that matters for the scope: the workspace's own, or the most exposed client's."""
    out = []
    for t in radar.radar(db)["threats"]:
        ms = [m for m in t["mappings"] if not ws or m["workspace_id"] == ws]
        if not ms:
            continue
        best = max(ms, key=lambda m: (m["exposure"]["status"] == "exposed", m["sector"]["score"]))
        exposed = [m["workspace_name"] for m in t["mappings"] if m["exposure"]["status"] == "exposed" and (not ws or m["workspace_id"] == ws)]
        out.append({"id": t["id"], "title": t["title"], "severity": t["severity"], "cves": t["cves"],
                    "exploitation_status": t["exploitation_status"], "kev": "cisa_kev" in t["exploitation_status"],
                    "zero_day": "zero_day" in t["exploitation_status"], "exploited": bool(EXPLOITED & set(t["exploitation_status"])),
                    "kev_due": t.get("kev_due"), "first_seen": t["first_seen"],
                    "sector_score": best["sector"]["score"], "sector_band": best["sector"]["band"],
                    "sector_label": best["sector"].get("sector_label"), "exposed_clients": exposed,
                    "hunt": best["hunt"]["status"], "epss": _epss(db, t["cves"])})
    out.sort(key=lambda x: (not x["exploited"], not x["exposed_clients"], SEV_ORDER.get(x["severity"], 9), -x["sector_score"]))
    return out


def _sector_ctx(workspaces: list[Workspace], ws: str | None) -> dict:
    scoped = [w for w in workspaces if not ws or w.id == ws]
    sectors = list(dict.fromkeys(w.sector for w in scoped if w.sector))
    label = (SECTOR_PROFILES.get(sectors[0], {}).get("label") if len(sectors) == 1
             else f"{len(sectors)} sectors" if sectors else "all sectors")
    return {"sectors": sectors, "label": label, "client": scoped[0].name if ws and scoped else None}


def _actors(db: Session, rows: list[Research], sectors: list[str]) -> dict:
    seen: Counter = Counter()
    ttps: dict[str, Counter] = {}
    for r in rows:
        rec = r.record or {}
        names = [a["name"] for a in rec.get("threat_actors", [])]
        techs = [m["technique_id"] for m in rec.get("mitre", [])]
        for n in names:
            seen[n] += 1
            ttps.setdefault(n, Counter()).update(techs)
    lib = {a.name.lower(): a for a in db.query(Actor).all()}
    out: dict[str, dict] = {}
    for n, c in seen.most_common(4):  # leave room for the sector's own adversaries
        a = lib.get(n.lower())
        out[n.lower()] = {"name": n, "kind": None, "aliases": (a.aliases if a else [])[:2], "research_count": c, "basis": "client",
                          "ttps": [t for t, _ in ttps.get(n, Counter()).most_common(3)], "motivation": (a.motivation if a else [])[:2]}
    for s in sectors:
        for p in SECTOR_PROFILES.get(s, {}).get("actors", []):
            key = p["name"].lower()
            if key in out:
                out[key]["kind"] = out[key]["kind"] or p["kind"]
                continue
            out[key] = {"name": p["name"], "kind": p["kind"], "aliases": p["aliases"][:2], "research_count": 0, "basis": "sector",
                        "ttps": [], "weight": p["weight"], "sector": SECTOR_PROFILES[s]["label"]}
    client = sorted((a for a in out.values() if a["basis"] == "client"), key=lambda a: (-a["research_count"], a["name"]))
    sector = sorted((a for a in out.values() if a["basis"] == "sector"), key=lambda a: (-a.get("weight", 0), a["name"]))
    items = (client + sector)[:7]
    mal: Counter = Counter()
    for r in rows:
        for m in (r.record or {}).get("malware_tools", []):
            mal[m["name"]] += 1
    malware = [{"name": n, "research_count": c, "basis": "client"} for n, c in mal.most_common(5)]
    if len(malware) < 4:
        have = {m["name"].lower() for m in malware}
        recent = db.query(MalwareTool).order_by(MalwareTool.last_seen.desc().nullslast()).limit(10).all()
        malware += [{"name": m.name, "type": m.type, "research_count": 0, "basis": "global"} for m in recent if m.name.lower() not in have][:5 - len(malware)]
    return {"actors": items, "malware": malware}


def _heatmap(rows: list[Research], lab_entries: list[dict], queries: list[Query]) -> list[dict]:
    research: Counter = Counter()
    for r in rows:
        research.update({m["technique_id"] for m in (r.record or {}).get("mitre", [])})
    lab: Counter = Counter()
    for e in lab_entries:
        lab.update({t["id"] for s in e.get("stages", []) for t in s.get("techniques", [])})
    q: Counter = Counter()
    for x in queries:
        q.update(set(x.techniques or []))
    tids = set(research) | set(lab) | set(q)
    out = []
    for tac in attack.TACTICS:
        cells = []
        for tid in tids:
            info = attack.technique(tid)
            if info and tac["id"] in info["tactic_ids"]:
                cells.append({"id": tid, "name": info["name"], "research": research[tid], "attack_lab": lab[tid], "queries": q[tid],
                              "score": research[tid] * 3 + lab[tid] * 2 + q[tid]})
        cells.sort(key=lambda c: (-c["score"], c["id"]))
        out.append({"id": tac["id"], "name": tac["name"], "techniques": cells})
    return out


def _featured(db: Session) -> dict | None:
    entries = [e for e in attack_lab.ENTRIES]
    for row in db.query(AttackLabEntry).filter(AttackLabEntry.state == "ready").all():
        if row.data:
            entries.append({**row.data, "slug": row.slug, "origin": "generated", "created_at": row.created_at})
    if not entries:
        return None
    def rank(e):
        created = _aware(e.get("created_at")) or datetime(2000, 1, 1, tzinfo=timezone.utc)
        return (SEV_ORDER.get(e.get("severity"), 9), e.get("origin") != "generated", -created.timestamp())
    e = sorted(entries, key=rank)[0]
    stages = []
    for s in e["stages"]:
        dets, _ = attack_lab.stage_specs(e, s)
        stages.append({"stage": s["stage"], "label": s.get("label") or s["stage"], "detections": len(dets),
                       "techniques": [t["id"] for t in s.get("techniques", [])][:2]})
    return {"slug": e["slug"], "title": e["title"], "summary": e.get("summary", ""), "severity": e.get("severity"),
            "cves": e.get("cves") or [], "origin": e.get("origin"), "status": e.get("status"), "stages": stages}


def build(db: Session, ws: str | None = None, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    ws = ws if ws and ws != "all" else None
    workspaces = db.query(Workspace).order_by(Workspace.name).all()
    sector = _sector_ctx(workspaces, ws)

    # --- Threat Radar
    threats = _threats(db, ws, workspaces)
    hot = [t for t in threats if t["exploited"] and (t["sector_band"] in ("high", "critical") or t["exposed_clients"] or t["sector_score"] >= 40)]
    sector_threats = {"count": len(hot), "exploited_total": sum(t["exploited"] for t in threats), "kev": sum(t["kev"] for t in hot),
                      "zero_day": sum(t["zero_day"] for t in hot), "sector_label": sector["label"],
                      "spark": _spark([datetime.fromisoformat(t["first_seen"]) for t in threats], now)}

    # --- Digest (last 36 h, Tier-1 verified count)
    clusters = digest_view.build(db, digest_view.WINDOW_HOURS, now)
    since = now - timedelta(hours=digest_view.WINDOW_HOURS)
    articles = db.query(FeedItem).filter(FeedItem.published >= since).count()
    feed_dates = [f.published for f in db.query(FeedItem.published).filter(FeedItem.published >= now - timedelta(days=SPARK_DAYS)).all()]
    digest = {"clusters": len(clusters), "articles": articles, "verified": sum(1 for c in clusters if c["verified"]),
              "multi_source": sum(1 for c in clusters if c["source_count"] > 1), "window_hours": digest_view.WINDOW_HOURS,
              "top": [{"id": c["id"], "title": c["title"], "score": c["score"], "source_count": c["source_count"], "kev": c["kev"]}
                      for c in clusters[:3]],
              "last_pull": ((db.get(Setting, "feed_ingest") or Setting(value={})).value or {}).get("at"),
              "spark": _spark(feed_dates, now)}

    # --- Research queue
    rows = [r for r in db.query(Research).all() if not ws or ws in (r.workspace_ids or [])]
    live = [r for r in rows if r.status != "archived"]
    results = [x for x in db.query(Result).all() if (not ws or x.workspace_id == ws) and x.research_id in {r.id for r in live}]
    queue = {"pending_hunts": sum(1 for x in results if x.status == "pending"),
             "in_review": sum(1 for r in live if r.status == "in_review"), "drafts": sum(1 for r in live if r.status == "draft"),
             "suspicious": sum(1 for x in results if x.status in ("suspicious", "confirmed")),
             "spark": _spark([r.created_at for r in rows], now)}

    # --- Arsenal (global library: never blank)
    iocs = db.query(Ioc).all()
    active_iocs = [i for i in iocs if i.verdict not in ("benign", "false_positive") and (_aware(i.expires_at) is None or _aware(i.expires_at) > now)]
    queries = db.query(Query).all()
    lab_entries = [attack_lab.detail(e) for e in attack_lab.ENTRIES]
    from .precision import DIALECTS
    stage_dets = sum(len(s["detections"]) for e in lab_entries for s in e["stages"])
    by_platform = Counter(q.platform for q in queries)
    arsenal = {"active_iocs": len(active_iocs), "iocs_total": len(iocs), "library_queries": len(queries),
               "stage_detections": stage_dets, "dialects": len(DIALECTS), "compiled_rules": len(queries) + stage_dets * len(DIALECTS),
               "spark": _spark([i.first_seen for i in iocs] + [q.updated_at for q in queries], now)}

    # --- Readiness by tool + source trust mix
    tools = [{"id": p, "count": by_platform.get(p, 0) + stage_dets} for p in ("spl", "kql_sentinel", "s1ql", "cql", "aql", "sigma")]
    others = sum(by_platform.get(p, 0) + stage_dets for p in DIALECTS if p not in {t["id"] for t in tools})
    from .corroboration import source_codes
    trust: Counter = Counter()
    for r in live:
        for code in source_codes((r.record or {}).get("sources", [])).values():
            if code["kind"] != "seed":
                trust[code["code"]] += 1
    readiness = {"tools": tools, "other_tools": others, "library_by_platform": dict(by_platform),
                 "trust": [{"code": c, "count": trust.get(c, 0)} for c in ("A1", "A2", "B2", "C3", "D4")],
                 "trust_basis": "client" if ws else "global"}

    return {
        "generated_at": now.isoformat(), "scope": {"ws": ws, **sector, "research_runs": len(live),
                                                   "basis": "client" if ws and len(live) >= 3 else "blended" if ws else "global"},
        "pulse": {"sector_threats": sector_threats, "digest": digest, "queue": queue, "arsenal": arsenal},
        "threats": threats[:5], "heatmap": _heatmap(live, lab_entries, queries), "featured": _featured(db),
        "adversaries": _actors(db, live, sector["sectors"]), "readiness": readiness,
    }
