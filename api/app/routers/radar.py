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


def _lab_entry(db: Session, slug: str) -> dict | None:
    """Curated entry (code) or a generated one (attack_lab_entry row), as a v2 dict with origin / verified / generation."""
    from .. import attack_lab
    from ..models import AttackLabEntry

    if slug in attack_lab.BY_SLUG:
        return attack_lab.BY_SLUG[slug]
    row = db.get(AttackLabEntry, slug)
    if row is None:
        return None
    if row.state != "ready" or not row.data:
        return {"slug": row.slug, "title": row.title, "origin": "generated", "verified": False, "state": row.state, "error": row.error,
                "generation": {"query": row.query, "state": row.state, "created_by": row.created_by, "created_at": row.created_at.isoformat()}}
    return {**row.data, "origin": "generated", "verified": row.verified, "verified_by": row.verified_by, "state": "ready",
            "generation": {**(row.data.get("generation") or {}), "state": "ready"}}


@router.get("/attack-lab")
def attack_lab_list(db: Session = Depends(get_db)):
    from .. import attack_lab
    from ..models import AttackLabEntry

    gen = []
    for row in db.query(AttackLabEntry).order_by(AttackLabEntry.created_at.desc()).limit(200).all():
        e = _lab_entry(db, row.slug)
        gen.append(attack_lab.summary(e) if e.get("state") == "ready" else
                   {"slug": row.slug, "title": row.title, "origin": "generated", "verified": False, "state": row.state, "error": row.error,
                    "cves": [], "sectors": [], "severity": "medium", "techniques": [], "status": row.state, "summary": "",
                    "generation": e["generation"]})
    return {"stages": [{"id": k, "label": v} for k, v in attack_lab.STAGES],
            "entries": gen + [attack_lab.summary(e) | {"state": "ready"} for e in attack_lab.ENTRIES]}


@router.get("/attack-lab/{slug}")
def attack_lab_entry(slug: str, db: Session = Depends(get_db)):
    from .. import attack_lab
    from ..models import ActiveThreat

    e = _lab_entry(db, slug)
    if e is None:
        raise HTTPException(404, "Attack Lab entry not found")
    if e.get("state", "ready") != "ready":
        return e
    tid = attack_lab.to_active_threat(e)["id"]
    return {**attack_lab.detail(e), "state": "ready", "radar_threat_id": tid if db.get(ActiveThreat, tid) else None}


class StudyIn(BaseModel):
    query: str = Field(min_length=3, max_length=500)
    research_id: str | None = None


@router.post("/attack-lab/generate", status_code=202)
def attack_lab_generate(body: StudyIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Build a visual walkthrough for any threat name, CVE, malware family, blog URL or research record. Any role."""
    from .. import attack_lab_gen

    row = attack_lab_gen.start(db, body.query, user.id, body.research_id)
    return {"slug": row.slug, "state": row.state}


def _generated_row(db: Session, slug: str, user: User):
    from ..models import AttackLabEntry

    _require_workspace_admin(user)  # leads and admins curate the shared library
    row = db.get(AttackLabEntry, slug)
    if row is None:
        raise HTTPException(404, "Only generated walkthroughs can be verified or deleted")
    return row


@router.post("/attack-lab/{slug}/verify")
def attack_lab_verify(slug: str, verified: bool = True, db: Session = Depends(get_db), user: User = Depends(current_user)):
    row = _generated_row(db, slug, user)
    if row.state != "ready":
        raise HTTPException(409, "Only a ready walkthrough can be verified")
    row.verified, row.verified_by = verified, user.id if verified else None
    db.commit()
    return {"slug": slug, "verified": row.verified}


@router.delete("/attack-lab/{slug}", status_code=204)
def attack_lab_delete(slug: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    row = _generated_row(db, slug, user)
    db.delete(row)
    db.commit()


@router.post("/attack-lab/{slug}/operationalize")
def attack_lab_operationalize(slug: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Add (or refresh) the entry as an active threat on Threat Radar, scored for every client's sector."""
    from .. import attack_lab
    from ..models import ActiveThreat

    e = _lab_entry(db, slug)
    if e is None or e.get("state", "ready") != "ready":
        raise HTTPException(404, "Attack Lab entry not found or not ready")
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


# ------------------------------------------------------------------ Zero-Day Fast-Track (app/zeroday.py)

class ZeroDayIn(BaseModel):
    cve: str | None = Field(default=None, max_length=30)
    product: str = Field(default="", max_length=200)
    description: str = Field(default="", max_length=4000)


@router.post("/zeroday")
def zero_day(body: ZeroDayIn, db: Session = Depends(get_db)):
    """Zero-Day Action Card: KEV / EPSS / NVD cross-check, client exposure, workarounds, compromise checks and Broad
    Sweep queries in every dialect. Needs a CVE, or a product plus a description."""
    from .. import zeroday

    if not (body.cve or "").strip() and not (body.product.strip() and body.description.strip()):
        raise HTTPException(422, "Enter a CVE, or a product and a description")
    try:
        return zeroday.brief(db, body.cve, body.product.strip(), body.description.strip())
    except ValueError as e:
        raise HTTPException(422, str(e)) from e


@router.get("/radar/threats/{tid}/cockpit")
def threat_cockpit(tid: str, db: Session = Depends(get_db)):
    """Hunter's Cockpit for one Threat Radar threat: brief, prerequisites, reliability and 12-dialect detections."""
    from .. import cockpit
    from ..models import ActiveThreat

    t = db.get(ActiveThreat, tid)
    if t is None:
        raise HTTPException(404, "Threat not found")
    return cockpit.for_threat(db, t)
