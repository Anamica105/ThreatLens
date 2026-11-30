"""Daily emerging-threat digest: status, preview and send-now (app/digest.py does the work)."""

from __future__ import annotations

import threading

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse
from sqlalchemy.orm import Session

from .. import digest
from ..db import get_db
from ..deps import current_user
from ..models import User

router = APIRouter(prefix="/api/digest", tags=["digest"])
ADMIN_ROLES = {"lead", "admin"}


@router.get("")
def digest_status(db: Session = Depends(get_db)):
    return digest.status(db)


@router.get("/preview", response_class=HTMLResponse)
def digest_preview(user: User = Depends(current_user)):
    """Rank today's feed items and render the email without researching, sending or marking anything as sent."""
    out = digest.run_digest(dry_run=True)
    if not out.get("ok"):
        raise HTTPException(409 if "already running" in out.get("error", "") else 502, out.get("error"))
    return HTMLResponse(out["html"])


@router.post("/run", status_code=202)
def digest_run(user: User = Depends(current_user)):
    """Send today's digest now, in the background (researches the top threats first when auto-research is on)."""
    if user.role not in ADMIN_ROLES:
        raise HTTPException(403, "Only a lead or admin can send the digest")
    threading.Thread(target=digest.run_digest, name="digest-manual", daemon=True).start()
    return {"started": True}


@router.get("/clusters")
def digest_clusters(hours: int = 36, db: Session = Depends(get_db)):
    """Daily Emerging-Threat Digest page: ranked DigestClusters from stored feed items plus the morning briefing."""
    from .. import digest_view

    return digest_view.page(db, max(6, min(hours, 168)))


@router.post("/refresh", status_code=202)
def digest_refresh(user: User = Depends(current_user)):
    """Pull every feed now (background). Leads and admins only: it hits every publisher."""
    from .. import feeds

    if user.role not in ADMIN_ROLES:
        raise HTTPException(403, "Only a lead or admin can refresh the feeds")
    threading.Thread(target=feeds.ingest, name="feeds-manual", daemon=True).start()
    return {"started": True}
