"""Settings > Feeds (feed health) and Settings > Automation (overnight auto-research rules)."""

from __future__ import annotations

import re
import threading
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import autorun, feeds
from ..db import get_db
from ..deps import current_user
from ..models import AutoRunRule, Setting, User, Workspace

router = APIRouter(prefix="/api", tags=["automation"])
ADMIN_ROLES = {"lead", "admin"}


def _require_admin(user: User) -> None:
    if user.role not in ADMIN_ROLES:
        raise HTTPException(403, "Only leads and admins can change automation")


@router.get("/feeds/health")
def feed_health(db: Session = Depends(get_db)):
    return {"feeds": feeds.health(db), "ingest": (db.get(Setting, feeds.INGEST_KEY) or Setting(value={})).value or {}}


class Conditions(BaseModel):
    kev_addition: bool = False
    min_cvss: float | None = Field(default=None, ge=0, le=10)
    min_sources: int | None = Field(default=None, ge=2, le=50)
    client_tech_match: bool = False


class RuleIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    enabled: bool = True
    conditions: Conditions
    workspace_ids: list[str] = []
    depth: str = Field(default="quick", pattern="^(quick|standard|deep)$")
    schedule_utc: str = "05:30"
    max_runs_per_night: int = Field(default=5, ge=1, le=20)
    max_tokens_per_run: int = Field(default=600_000, ge=10_000, le=5_000_000)
    daily_token_ceiling: int = Field(default=2_000_000, ge=10_000, le=50_000_000)


def _validate(db: Session, body: RuleIn) -> None:
    c = body.conditions
    if not (c.kev_addition or c.min_cvss is not None or c.min_sources is not None or c.client_tech_match):
        raise HTTPException(422, "Pick at least one trigger condition")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", body.schedule_utc):
        raise HTTPException(422, "Schedule must be HH:MM (UTC, 24-hour)")
    if body.max_tokens_per_run > body.daily_token_ceiling:
        raise HTTPException(422, "Tokens per run cannot exceed the daily token ceiling")
    bad = [w for w in body.workspace_ids if db.get(Workspace, w) is None]
    if bad:
        raise HTTPException(422, f"Unknown workspace(s): {', '.join(bad)}")


def rule_dict(r: AutoRunRule) -> dict:
    return {"id": r.id, "name": r.name, "enabled": r.enabled, "conditions": r.conditions or {}, "workspace_ids": r.workspace_ids or [],
            "depth": r.depth, "schedule_utc": r.schedule_utc, "max_runs_per_night": r.max_runs_per_night,
            "max_tokens_per_run": r.max_tokens_per_run, "daily_token_ceiling": r.daily_token_ceiling, "created_by": r.created_by,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None}


@router.get("/automation/rules")
def list_rules(db: Session = Depends(get_db)):
    return {"rules": [rule_dict(r) for r in db.query(AutoRunRule).order_by(AutoRunRule.schedule_utc, AutoRunRule.name).all()],
            "status": autorun.status(db)}


@router.post("/automation/rules")
def create_rule(body: RuleIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_admin(user)
    _validate(db, body)
    r = AutoRunRule(id=f"AR-{uuid.uuid4().hex[:6]}", created_by=user.id, updated_at=datetime.now(timezone.utc),
                    **{**body.model_dump(), "conditions": body.conditions.model_dump()})
    db.add(r)
    db.commit()
    return rule_dict(r)


@router.put("/automation/rules/{rid}")
def update_rule(rid: str, body: RuleIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_admin(user)
    r = db.get(AutoRunRule, rid)
    if r is None:
        raise HTTPException(404, "Rule not found")
    _validate(db, body)
    for k, v in {**body.model_dump(), "conditions": body.conditions.model_dump()}.items():
        setattr(r, k, v)
    r.updated_at = datetime.now(timezone.utc)
    db.commit()
    return rule_dict(r)


@router.delete("/automation/rules/{rid}", status_code=204)
def delete_rule(rid: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_admin(user)
    r = db.get(AutoRunRule, rid)
    if r is None:
        raise HTTPException(404, "Rule not found")
    db.delete(r)
    db.commit()


@router.post("/automation/rules/{rid}/run", status_code=202)
def run_rule_now(rid: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Run a rule now (background), with the same caps as the scheduled run; counts towards tonight's caps."""
    _require_admin(user)
    r = db.get(AutoRunRule, rid)
    if r is None or not r.enabled:
        raise HTTPException(404, "Rule not found or disabled")
    threading.Thread(target=autorun.run_rule, args=(rid,), name=f"autorun-{rid}", daemon=True).start()
    return {"started": True}


# ------------------------------------------------------------------ Settings > Sources (feed registry)

class FeedIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    url: str = Field(min_length=8, max_length=1000)
    kind: str = Field(default="rss", pattern="^(rss|atom|json|kev_json)$")
    domains: list[str] = []
    fallback_urls: list[str] = []
    code: str = Field(default="C3", pattern="^(A1|A2|B2|C3|D4)$")
    enabled: bool = True


def _feeds_payload(db: Session) -> dict:
    from .. import source_registry
    from ..models import FeedSource

    health = {h["vendor_id"]: h for h in feeds.health(db)}
    rows = db.query(FeedSource).order_by(FeedSource.tier, FeedSource.name).all()
    return {"feeds": [source_registry.feed_dict(r, health.get(r.id)) for r in rows], "labels": source_registry.LABELS}


def _check_url(url: str) -> None:
    from ..sources import is_public_url

    if not re.match(r"^https?://", url) or not is_public_url(url):
        raise HTTPException(422, "Feed URL must be a public http(s) address")


@router.get("/sources/feeds")
def list_feeds(db: Session = Depends(get_db)):
    return _feeds_payload(db)


@router.post("/sources/feeds")
def add_feed(body: FeedIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """New feeds join as Tier 2 (discovered) until a lead / admin promotes them after review."""
    from .. import source_registry
    from ..models import FeedSource

    _require_admin(user)
    _check_url(body.url)
    fid = re.sub(r"[^a-z0-9]+", "_", body.name.lower()).strip("_")[:36] or uuid.uuid4().hex[:8]
    if db.get(FeedSource, fid):
        raise HTTPException(409, "A feed with this name already exists")
    if body.code in ("A1", "A2", "B2"):
        raise HTTPException(422, "New feeds start below B2; promote them to Tier 1 after review")
    db.add(FeedSource(id=fid, name=body.name, url=body.url, kind=body.kind, domains=body.domains, fallback_urls=body.fallback_urls,
                      tier="tier2_discovered", code=body.code, enabled=body.enabled, builtin=False, added_by=user.id,
                      created_at=datetime.now(timezone.utc)))
    db.commit()
    source_registry.refresh(db)
    return _feeds_payload(db)


class FeedPatch(BaseModel):
    enabled: bool | None = None
    name: str | None = None
    url: str | None = None
    fallback_urls: list[str] | None = None


@router.put("/sources/feeds/{fid}")
def update_feed(fid: str, body: FeedPatch, db: Session = Depends(get_db), user: User = Depends(current_user)):
    from .. import source_registry
    from ..models import FeedSource

    _require_admin(user)
    row = db.get(FeedSource, fid)
    if row is None:
        raise HTTPException(404, "Feed not found")
    if body.url is not None:
        _check_url(body.url)
    for k, v in body.model_dump(exclude_none=True).items():
        setattr(row, k, v)
    db.commit()
    source_registry.refresh(db)
    return _feeds_payload(db)


@router.post("/sources/feeds/{fid}/promote")
def promote_feed(fid: str, tier1: bool = True, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Promote a reviewed feed to Tier 1 (B2 Vetted Publisher), or demote it back to Tier 2."""
    from .. import source_registry
    from ..models import FeedSource

    _require_admin(user)
    row = db.get(FeedSource, fid)
    if row is None:
        raise HTTPException(404, "Feed not found")
    if tier1:
        row.tier, row.code = "tier1_verified", ("A1" if row.code == "A1" else "B2")
        row.promoted_by, row.promoted_at = user.id, datetime.now(timezone.utc)
    else:
        row.tier, row.code = "tier2_discovered", "C3"
        row.promoted_by = row.promoted_at = None
    db.commit()
    source_registry.refresh(db)
    return _feeds_payload(db)


@router.post("/sources/feeds/{fid}/test")
def test_feed(fid: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Fetch one feed now (same resilient fetcher) and report entries or the classified error. Updates its health."""
    from .. import source_registry
    from ..models import FeedSource

    _require_admin(user)
    row = db.get(FeedSource, fid)
    if row is None:
        raise HTTPException(404, "Feed not found")
    v = source_registry._row_to_vendor(row)
    (_, feed, err), = feeds.pull_all([v])
    entries = [{"title": (e.get("title") or "")[:160], "link": e.get("link", "")} for e in (feed.entries[:5] if feed else [])]
    return {"ok": err is None, "entries": entries, "count": len(feed.entries) if feed else 0,
            "error": getattr(err, "detail", str(err)) if err else None, "error_kind": getattr(err, "kind", None)}


@router.delete("/sources/feeds/{fid}", status_code=204)
def delete_feed(fid: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    from .. import source_registry
    from ..models import FeedSource

    _require_admin(user)
    row = db.get(FeedSource, fid)
    if row is None:
        raise HTTPException(404, "Feed not found")
    if row.builtin:
        raise HTTPException(409, "Built-in publishers can be disabled but not deleted")
    db.delete(row)
    db.commit()
    source_registry.refresh(db)
