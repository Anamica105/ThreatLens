"""Scheduled overnight auto-research (AutoRunRule).

At each enabled rule's `schedule_utc` (once per UTC day) the worker:
  1. refreshes the feeds (app/feeds.ingest) and builds the last 36 h of DigestClusters (app/digest_view),
  2. keeps clusters that meet ANY of the rule's conditions:
       kev_addition       a CISA KEV entry is in the cluster, or one of its CVEs was added to KEV in the window
       min_cvss           the highest NVD CVSS base score of the cluster's CVEs is >= the value
       min_sources        the cluster is covered by >= N independent publishers
       client_tech_match  a client's inventory names a technology the articles mention
     and that have not been auto-researched in the last 7 days,
  3. researches the highest-ranked ones, one at a time, through the normal 10-stage pipeline with every cluster
     source as a seed URL (S1..SN), under hard caps:
       max_runs_per_night   runs started by this rule tonight
       max_tokens_per_run   enforced as the run's token budget (the run stops at the next stage boundary)
       daily_token_ceiling  the rule pauses for the night once its runs have used this many tokens
  4. tags each record "Auto-Researched Overnight" and moves it to In review. Nothing is ever published automatically:
     publishing stays a reviewer action.

State (per night, per rule, and a capped history) lives in the `setting` row ``autorun_state``.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from . import digest_view, feeds
from .config import get_settings
from .db import SessionLocal
from .models import AutoRunRule, FeedItem, Research, Run, Setting, User, Workspace
from .records import log_activity

log = logging.getLogger(__name__)

STATE_KEY = "autorun_state"
HISTORY_MAX = 200
TLP_ORDER = ["CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"]
_lock = threading.Lock()


def now() -> datetime:
    return datetime.now(timezone.utc)


def _state(db: Session) -> dict:
    row = db.get(Setting, STATE_KEY)
    return dict((row.value if row else None) or {"last_date": {}, "nights": {}, "history": []})


def _save_state(db: Session, st: dict) -> None:
    row = db.get(Setting, STATE_KEY)
    if row is None:
        db.add(Setting(key=STATE_KEY, value=st))
    else:
        row.value = st


def due(rule: AutoRunRule, at: datetime, last_date: str | None) -> bool:
    hh, _, mm = (rule.schedule_utc or "05:30").partition(":")
    slot = at.replace(hour=int(hh), minute=int(mm or 0), second=0, microsecond=0)
    return at >= slot and last_date != at.date().isoformat()


# ------------------------------------------------------------------ conditions


def kev_additions(db: Session, since: datetime) -> set[str]:
    rows = db.query(FeedItem).filter(FeedItem.vendor_id == "cisa_kev", FeedItem.published >= since).all()
    return {c for r in rows for c in (r.cves or [])}


def max_cvss(db: Session, cves: list[str]) -> float | None:
    """Highest NVD CVSS base score (cached NVD lookups; None when enrichment is off or nothing is known)."""
    if not cves or not get_settings().cve_enrichment:
        return None
    from . import vulns

    best = None
    with vulns._client() as client:
        for c in cves[:5]:
            try:
                d, _ = vulns.nvd_lookup(db, c, client)
            except Exception:  # noqa: BLE001 - NVD down: the condition just does not fire
                continue
            score = ((d or {}).get("cvss") or {}).get("score")
            if score is not None:
                best = max(best or 0.0, float(score))
    return best


def matches(rule: AutoRunRule, c: dict, kev: set[str], cvss=None) -> list[str]:
    """Reasons this cluster meets the rule (conditions are OR-ed). `cvss(cves)` is called only when needed."""
    cond = rule.conditions or {}
    why = []
    if cond.get("kev_addition") and (c["kev"] or kev.intersection(c["cves"])):
        why.append("CISA KEV addition")
    if cond.get("min_sources") and c["independent_vendors"] >= int(cond["min_sources"]):
        why.append(f"Corroborated by {c['independent_vendors']} sources")
    if cond.get("client_tech_match") and c["impacts"]:
        why.append("Matches " + ", ".join(i["name"] for i in c["impacts"]))
    if cond.get("min_cvss") and c["cves"] and cvss is not None:
        score = cvss(c["cves"])
        if score is not None and score >= float(cond["min_cvss"]):
            why.append(f"CVSS {score:.1f}")
    return why


# ------------------------------------------------------------------ execution


def _system_user(db: Session, rule: AutoRunRule) -> User | None:
    u = db.get(User, rule.created_by) if rule.created_by else None
    return u or db.query(User).filter(User.role.in_(["admin", "lead"])).order_by(User.id).first()


def _targets(db: Session, rule: AutoRunRule, c: dict) -> list[str]:
    if rule.workspace_ids:
        return [w for w in rule.workspace_ids if db.get(Workspace, w)]
    if c["impacts"]:
        return [i["workspace_id"] for i in c["impacts"]]
    from .digest import digest_workspace

    ws = digest_workspace(db)
    return [ws.id] if ws else []


def _strictest_tlp(db: Session, wids: list[str]) -> str:
    tlps = [(db.get(Workspace, w).default_tlp or "AMBER") for w in wids]
    return max(tlps or ["AMBER"], key=lambda t: TLP_ORDER.index(t) if t in TLP_ORDER else 2)


def start_cluster_run(db: Session, c: dict, wids: list[str], user: User, depth: str, extra_config: dict) -> tuple[str, str]:
    """Create a draft research run seeded with every cluster source (Stage 2 keeps them all as S1..SN)."""
    from .routers import research as research_router
    from .routers.intake import _platforms_for

    lines = [c["title"]]
    ents = c["cves"] + c["actors"] + c["malware"]
    if ents:
        lines.append("Entities: " + ", ".join(ents))
    lines += [f"- {s['publisher']}: {s['title']}" for s in c["sources"][:12]]
    body = research_router.NewRun(seed="\n".join(lines), seed_urls=[s["url"] for s in c["sources"]], workspace_ids=wids,
                                  platforms=_platforms_for(db, wids), depth=depth if depth in ("quick", "standard", "deep") else "quick",
                                  tlp=_strictest_tlp(db, wids), draft=True)
    out = research_router.create_research(body, db=db, user=user)
    run = db.get(Run, out["run_id"])
    run.config = {**(run.config or {}), **extra_config}
    db.commit()
    return out["id"], out["run_id"]


def _finish(rid: str, run_id: str, rule: AutoRunRule, c: dict, reasons: list[str], at: datetime) -> dict:
    with SessionLocal() as db:
        r = db.get(Research, rid)
        run = db.get(Run, run_id)
        tokens = int(run.cost_tokens or 0) if run else 0
        ok = r is not None and bool(r.record) and r.status != "failed"
        if r is not None:
            rec = dict(r.record or {})
            rec["auto_research"] = {"rule_id": rule.id, "rule_name": rule.name, "at": at.isoformat(), "reasons": reasons,
                                    "cluster_id": c["id"], "cluster_keys": c["keys"], "source_count": c["source_count"],
                                    "tokens": tokens, "run_status": run.status if run else None}
            rec["tags"] = list(dict.fromkeys((rec.get("tags") or []) + ["auto-overnight"]))
            r.record = rec
            if ok:
                r.status = "in_review"  # never published automatically: a reviewer publishes
            log_activity(db, rid, "status", "Auto-researched overnight · " + ("placed In review" if ok else "run did not complete")
                         + f" · rule “{rule.name}”", None)
        db.commit()
        return {"research_id": rid, "tokens": tokens, "ok": ok, "run_status": run.status if run else None}


def run_rule(rule_id: str, at: datetime | None = None, refresh: bool = True, execute=None, hours: int | None = None) -> dict:
    """One night's work for one rule over the last `hours` (default: the digest window, 36 h).
    `execute(run_id)` runs the pipeline (injectable for tests)."""
    from .pipeline import runner

    execute = execute or runner.execute_run
    at = at or now()
    night = at.date().isoformat()
    if refresh:
        feeds.ingest(at=at)
    with SessionLocal() as db:
        rule = db.get(AutoRunRule, rule_id)
        if rule is None or not rule.enabled:
            return {"ok": False, "error": "Rule not found or disabled"}
        st = _state(db)
        tonight = dict((st.get("nights", {}).get(night) or {}).get(rule.id) or {"runs": 0, "tokens": 0, "research_ids": []})
        window = hours or digest_view.WINDOW_HOURS
        clusters = digest_view.build(db, window, at)
        kev = kev_additions(db, at - timedelta(hours=window))
        cvss_cache: dict[tuple, float | None] = {}

        def cvss(cves: list[str]):
            k = tuple(cves)
            if k not in cvss_cache:
                cvss_cache[k] = max_cvss(db, cves)
            return cvss_cache[k]

        candidates = []
        for c in clusters:
            if c["auto_research"] or not c["verified"]:
                continue  # already researched, or no Tier-1 (verified publisher) source: never auto-run on OSINT alone
            why = matches(rule, c, kev, cvss)
            if why:
                candidates.append((c, why))
        user = _system_user(db, rule)
        rule_snapshot = AutoRunRule(id=rule.id, name=rule.name, max_runs_per_night=rule.max_runs_per_night,
                                    max_tokens_per_run=rule.max_tokens_per_run, daily_token_ceiling=rule.daily_token_ceiling,
                                    depth=rule.depth, workspace_ids=list(rule.workspace_ids or []), conditions=dict(rule.conditions or {}))
        user_id = user.id if user else None

    started, paused = [], None
    for c, why in candidates:
        if tonight["runs"] >= rule_snapshot.max_runs_per_night:
            paused = f"Nightly run cap reached ({rule_snapshot.max_runs_per_night})"
            break
        remaining = rule_snapshot.daily_token_ceiling - tonight["tokens"]
        if remaining <= 0:
            paused = f"Daily token ceiling reached ({rule_snapshot.daily_token_ceiling:,})"
            break
        per_run = max(1, min(rule_snapshot.max_tokens_per_run, remaining))
        with SessionLocal() as db:
            user = db.get(User, user_id) if user_id else None
            wids = _targets(db, rule_snapshot, c)
            if user is None or not wids:
                continue
            rid, run_id = start_cluster_run(db, c, wids, user, rule_snapshot.depth,
                                            {"max_tokens": per_run, "enforce_budget": True, "auto_rule_id": rule_snapshot.id})
            log_activity(db, rid, "created", f"Started by overnight rule “{rule_snapshot.name}”: {'; '.join(why)}", user.id)
            db.commit()
        try:
            execute(run_id)
        except Exception:  # noqa: BLE001 - one failed run must not stop the night
            log.exception("autorun: run %s failed", run_id)
        res = _finish(rid, run_id, rule_snapshot, c, why, at)
        tonight["runs"] += 1
        tonight["tokens"] += res["tokens"]
        tonight["research_ids"] = tonight.get("research_ids", []) + [rid]
        started.append({**res, "cluster": c["label"], "reasons": why})

    result = {"ok": True, "rule_id": rule_snapshot.id, "night": night, "candidates": len(candidates), "started": started,
              "runs_tonight": tonight["runs"], "tokens_tonight": tonight["tokens"], "paused": paused,
              "skipped": max(0, len(candidates) - len(started))}
    with SessionLocal() as db:
        st = _state(db)
        st.setdefault("last_date", {})[rule_snapshot.id] = night
        nights = st.setdefault("nights", {})
        nights.setdefault(night, {})[rule_snapshot.id] = {**tonight, "paused": paused, "finished_at": now().isoformat()}
        for k in sorted(nights)[:-14]:  # keep two weeks
            nights.pop(k, None)
        st["history"] = ([{"at": now().isoformat(), "rule_id": rule_snapshot.id, "rule_name": rule_snapshot.name, **s} for s in started]
                         + ([{"at": now().isoformat(), "rule_id": rule_snapshot.id, "rule_name": rule_snapshot.name, "paused": paused}] if paused else [])
                         + ([{"at": now().isoformat(), "rule_id": rule_snapshot.id, "rule_name": rule_snapshot.name,
                              "note": f"No threat in the last {window} h met the rule"}] if not candidates else [])
                         + list(st.get("history", [])))[:HISTORY_MAX]
        _save_state(db, st)
        db.commit()
    log.info("autorun: rule %s: %d candidate(s), %d run(s), %s tokens%s", rule_snapshot.id, len(candidates), len(started),
             f"{tonight['tokens']:,}", f", paused: {paused}" if paused else "")
    return result


def tick(at: datetime | None = None) -> list[dict]:
    """Called every minute by the scheduler thread: run every enabled rule that is due today (one at a time)."""
    at = at or now()
    if not _lock.acquire(blocking=False):
        return []
    try:
        with SessionLocal() as db:
            st = _state(db)
            due_ids = [r.id for r in db.query(AutoRunRule).filter(AutoRunRule.enabled.is_(True)).order_by(AutoRunRule.schedule_utc).all()
                       if due(r, at, st.get("last_date", {}).get(r.id))]
        out = []
        for i, rid in enumerate(due_ids):
            out.append(run_rule(rid, at, refresh=(i == 0)))
        return out
    finally:
        _lock.release()


def status(db: Session, at: datetime | None = None) -> dict:
    at = at or now()
    st = _state(db)
    night = at.date().isoformat()
    return {"tonight": (st.get("nights") or {}).get(night, {}), "last_date": st.get("last_date", {}),
            "history": (st.get("history") or [])[:50], "running": _lock.locked()}


def ensure_example_rule(db: Session) -> None:
    """Seed one example rule, disabled, the first time only (deleting it does not bring it back)."""
    if db.get(Setting, "autorun_seeded") is not None:
        return
    if not db.query(AutoRunRule).count():
        db.add(AutoRunRule(id="AR-default", name="High-priority overnight", enabled=False,
                           conditions={"kev_addition": True, "min_cvss": 9.0, "min_sources": 3, "client_tech_match": True},
                           workspace_ids=[], depth="quick", schedule_utc="05:30", max_runs_per_night=5,
                           max_tokens_per_run=600_000, daily_token_ceiling=2_000_000, created_by=None, updated_at=now()))
    db.add(Setting(key="autorun_seeded", value={"at": now().isoformat()}))
    db.commit()
