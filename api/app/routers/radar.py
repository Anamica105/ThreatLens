"""Threat Radar: top active threats with per-client exposure, hunt readiness and mapped hunt requirements."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .. import radar as radar_core
from ..db import get_db

router = APIRouter(prefix="/api/radar", tags=["radar"])


@router.get("")
def get_radar(db: Session = Depends(get_db)):
    return radar_core.radar(db)
