"""Threat Radar: top active threats with per-client exposure, hunt readiness and mapped hunt requirements.

Also the client inventory (Workspace.environment) that the radar and the IoC target-asset filter read.
"""

import ipaddress
import re
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import radar as radar_core
from ..client_assets import AssetIndex, normalize_domain, valid_domain, valid_hostname
from ..db import get_db
from ..deps import current_user
from ..models import User, Workspace
from .misc import _require_workspace_admin

router = APIRouter(prefix="/api", tags=["radar"])

_SLUG = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,63}$")


@router.get("/radar")
def get_radar(db: Session = Depends(get_db)):
    return radar_core.radar(db)


@router.get("/radar/catalog")
def radar_catalog():
    """Vocabularies for the inventory editor: known technology tags and normalized log categories."""
    return {
        "technologies": [{"tag": t, "label": d["label"]} for t, d in radar_core.TECHNOLOGIES.items()],
        "log_categories": [{"id": k, "label": v} for k, v in radar_core.LOG_CATEGORIES.items()],
    }


@router.get("/client-assets")
def client_assets(db: Session = Depends(get_db)):
    """Every client's own domains, hostnames and IP ranges, for the Research → New target-asset preview."""
    return {"clients": AssetIndex.load(db).as_list()}


class TechIn(BaseModel):
    tag: str = Field(min_length=1, max_length=64)
    name: str = Field(default="", max_length=120)
    version: str = Field(default="", max_length=60)
    assets: list[str] = Field(default=[], max_length=200)


class LogSourceIn(BaseModel):
    category: str = Field(min_length=1, max_length=64)
    platform: Literal["splunk", "sentinel", "defender", "crowdstrike", "elastic", "qradar", "chronicle", "other"] = "splunk"
    sourcetype: str = Field(default="", max_length=200)
    index: str = Field(default="", max_length=120)
    table: str = Field(default="", max_length=120)
    filter: str = Field(default="", max_length=300)
    fields: list[str] = Field(default=[], max_length=100)
    status: Literal["active", "degraded", "planned"] = "active"


class EnvironmentIn(BaseModel):
    inventory_complete: bool = False
    domains: list[str] = Field(default=[], max_length=200)
    hostnames: list[str] = Field(default=[], max_length=2000)
    ip_ranges: list[str] = Field(default=[], max_length=500)
    tech_stack: list[TechIn] = Field(default=[], max_length=300)
    log_sources: list[LogSourceIn] = Field(default=[], max_length=300)


def _clean(body: EnvironmentIn) -> dict:
    errors = []
    domains = [normalize_domain(d) for d in body.domains if d.strip()]
    errors += [f"Not a domain: {d}" for d in domains if not valid_domain(d)]
    hostnames = [normalize_domain(h) for h in body.hostnames if h.strip()]
    errors += [f"Not a hostname: {h}" for h in hostnames if not valid_hostname(h)]
    ranges = []
    for r in (x.strip() for x in body.ip_ranges if x.strip()):
        try:
            ranges.append(str(ipaddress.ip_network(r, strict=False)))
        except ValueError:
            errors.append(f"Not an IP address or CIDR range: {r}")
    tech = []
    for t in body.tech_stack:
        tag = t.tag.strip().lower()
        if not _SLUG.match(tag):
            errors.append(f"Technology tags are lower-case words joined by hyphens: {t.tag}")
        label = radar_core.TECHNOLOGIES.get(tag, {}).get("label", "")
        tech.append({"tag": tag, "name": t.name.strip() or label or tag, "version": t.version.strip(),
                     "assets": [a.strip() for a in t.assets if a.strip()]})
    logs = []
    for s in body.log_sources:
        cat = s.category.strip().lower()
        if not _SLUG.match(cat):
            errors.append(f"Log categories are lower-case words joined by underscores: {s.category}")
        if not (s.index.strip() or s.table.strip()):
            errors.append(f"Log source {cat}: give the SIEM index or the table it lands in")
        logs.append({"category": cat, "platform": s.platform, "sourcetype": s.sourcetype.strip(), "index": s.index.strip(),
                     "table": s.table.strip(), "filter": s.filter.strip(), "fields": [f.strip() for f in s.fields if f.strip()],
                     "status": s.status})
    if errors:
        raise HTTPException(422, "; ".join(dict.fromkeys(errors)))
    return {"inventory_complete": body.inventory_complete, "inventory_updated": datetime.now(timezone.utc).date().isoformat(),
            "domains": list(dict.fromkeys(domains)), "hostnames": list(dict.fromkeys(hostnames)), "ip_ranges": list(dict.fromkeys(ranges)),
            "tech_stack": tech, "log_sources": logs}


@router.get("/workspaces/{wid}/environment")
def get_environment(wid: str, db: Session = Depends(get_db)):
    w = db.get(Workspace, wid)
    if w is None:
        raise HTTPException(404, "Workspace not found")
    env = w.environment or {}
    return {"inventory_complete": False, "inventory_updated": None, "domains": [], "hostnames": [], "ip_ranges": [],
            "tech_stack": [], "log_sources": [], **env}


@router.put("/workspaces/{wid}/environment")
def put_environment(wid: str, body: EnvironmentIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    _require_workspace_admin(user)
    w = db.get(Workspace, wid)
    if w is None:
        raise HTTPException(404, "Workspace not found")
    env = _clean(body)
    w.environment = env
    db.commit()
    return env


# ------------------------------------------------------------------ sector-first profile


@router.get("/sectors")
def sector_profiles():
    """SECTOR_PROFILES for the UI (actors, technologies, impact drivers) plus the supported query dialects."""
    from ..sectors import DIALECTS, SECTOR_PROFILES

    return {"sectors": [{"id": k, **{x: v[x] for x in ("label", "actors", "technologies", "impact_drivers")}} for k, v in SECTOR_PROFILES.items()],
            "dialects": DIALECTS}


class ProfileIn(BaseModel):
    sector: str
    region: str = Field(default="", max_length=60)
    dialect: Literal["spl", "kql", "sigma", "aql"] = "sigma"


@router.put("/workspaces/{wid}/profile")
def put_profile(wid: str, body: ProfileIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    from ..sectors import SECTORS

    _require_workspace_admin(user)
    w = db.get(Workspace, wid)
    if w is None:
        raise HTTPException(404, "Workspace not found")
    if body.sector not in SECTORS:
        raise HTTPException(422, f"Unknown sector: {body.sector}")
    w.sector, w.region, w.dialect = body.sector, body.region.strip() or None, body.dialect
    db.commit()
    return {"sector": w.sector, "region": w.region, "dialect": w.dialect, "telemetry_connector": w.telemetry_connector}


@router.delete("/workspaces/{wid}/environment", status_code=204)
def clear_environment(wid: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Drop the optional inventory: the client becomes sector-only (no client data held)."""
    _require_workspace_admin(user)
    w = db.get(Workspace, wid)
    if w is None:
        raise HTTPException(404, "Workspace not found")
    w.environment = None
    db.commit()


# ------------------------------------------------------------------ Attack Lab


@router.get("/attack-lab")
def attack_lab_list():
    from .. import attack_lab

    return {"stages": [{"id": k, "label": v} for k, v in attack_lab.STAGES], "entries": [attack_lab.summary(e) for e in attack_lab.ENTRIES]}


@router.get("/attack-lab/{slug}")
def attack_lab_entry(slug: str, db: Session = Depends(get_db)):
    from .. import attack_lab
    from ..models import ActiveThreat

    e = attack_lab.BY_SLUG.get(slug)
    if e is None:
        raise HTTPException(404, "Attack Lab entry not found")
    tid = attack_lab.to_active_threat(e)["id"]
    return {**attack_lab.detail(e), "radar_threat_id": tid if db.get(ActiveThreat, tid) else None}


@router.post("/attack-lab/{slug}/operationalize")
def attack_lab_operationalize(slug: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Add (or refresh) the entry as an active threat on Threat Radar, scored for every client's sector."""
    from .. import attack_lab
    from ..models import ActiveThreat

    e = attack_lab.BY_SLUG.get(slug)
    if e is None:
        raise HTTPException(404, "Attack Lab entry not found")
    t = attack_lab.to_active_threat(e)
    row = db.get(ActiveThreat, t["id"])
    now = datetime.now(timezone.utc)
    if row is None:
        row = ActiveThreat(id=t["id"], first_seen=now)
        db.add(row)
    for k in ("title", "cves", "severity", "exploitation_status", "affected_technologies", "detail"):
        setattr(row, k, t[k])
    row.active, row.updated_at = True, now
    db.commit()
    return {"threat_id": row.id, "created_by": user.id}
