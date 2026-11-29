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
