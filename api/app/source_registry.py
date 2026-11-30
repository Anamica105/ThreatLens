"""Tiered source verification: the feed registry (Settings > Sources) and NATO Admiralty reliability codes.

Tier 1 ("Verified Publisher"): the built-in vetted publishers, CISA KEV, government CERTs and vendor PSIRTs, plus feeds
a lead / admin promotes after review. Only Tier-1 sources may trigger overnight auto-runs or standalone Digest alerts.
Tier 2 ("Discovered"): open-web, NVD / GitHub advisory references found during active CVE / zero-day lookups, and feeds
added but not yet promoted.

Codes (reliability letter + information credibility):
  A1 Official Advisory      government advisories, CISA KEV, vendor PSIRT bulletins
  A2 Official Database      NVD, CVE.org, GitHub Security Advisories
  B2 Vetted Publisher       Tier-1 research publishers
  C3 Reputable Secondary    established security press
  D4 Unverified OSINT       everything else (blogs, repos, social, paste sites)

The registry lives in the `feed_source` table, seeded from sources.BUILTIN_VENDORS. `refresh()` rewrites
sources.VENDORS in place (enabled feeds only), so every existing caller (feeds, discovery, digest) follows the registry.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from .models import FeedSource

LABELS = {"A1": "Official Advisory", "A2": "Official Database", "B2": "Vetted Publisher", "C3": "Reputable Secondary",
          "D4": "Unverified OSINT", "E5": "Unreliable", "F6": "Cannot be judged"}
TRUSTED_LETTERS = {"A", "B"}          # corroborate on their own
LOW_TRUST_LETTERS = {"D", "E", "F"}   # alone, their IoCs are quarantined
GOV_IDS = {"cisa", "cisa_kev", "ncsc", "certeu", "acsc"}

PSIRT_DOMAINS = ["msrc.microsoft.com", "sec.cloudapps.cisco.com", "fortiguard.com", "security.paloaltonetworks.com", "support.citrix.com",
                 "support.broadcom.com", "www.vmware.com", "support.sap.com", "mitel.com", "drupal.org", "ivanti.com", "sonicwall.com",
                 "support.f5.com", "my.f5.com", "atlassian.com", "jfrog.com", "oracle.com", "chromereleases.googleblog.com",
                 "security.apple.com", "support.apple.com", "sentinelone.com", "crowdstrike.com"]
PSIRT_PATH = re.compile(r"(security[-_]?advisor|psirt|security[-_]?bulletin|/sa-core|/security/|cve-\d{4})", re.I)
GOV_DOMAINS = ["cisa.gov", "ncsc.gov.uk", "cert.europa.eu", "cyber.gov.au", "bsi.bund.de", "cert.gov", "ic3.gov", "fbi.gov"]
DB_DOMAINS = ["nvd.nist.gov", "cve.org", "cve.mitre.org", "github.com/advisories", "osv.dev"]
PRESS_DOMAINS = ["bleepingcomputer.com", "therecord.media", "securityweek.com", "darkreading.com", "thehackernews.com",
                 "krebsonsecurity.com", "arstechnica.com", "theregister.com", "cyberscoop.com", "helpnetsecurity.com"]


def _host_matches(host: str, domains: list[str], url: str = "") -> bool:
    for d in domains:
        if "/" in d:
            if d in url:
                return True
        elif host == d or host.endswith("." + d):
            return True
    return False


def classify(url: str = "", vendor: dict | None = None, origin: str | None = None) -> dict:
    """SourceReliability for one source: {tier, code, label, kind, feed_id?}."""
    u = (url or "").lower()
    host = (urlparse(u).hostname or "").removeprefix("www.")
    if origin == "seed_text":
        return {"tier": "tier2_discovered", "code": "F6", "label": "Analyst seed text", "kind": "seed"}
    if vendor and vendor.get("tier") == "tier1_verified":
        code = vendor.get("code") or ("A1" if vendor["id"] in GOV_IDS else "B2")
        kind = "kev" if vendor["id"] == "cisa_kev" else "vetted_feed"
        return {"tier": "tier1_verified", "code": code, "label": LABELS.get(code, code), "kind": kind, "feed_id": vendor["id"]}
    if _host_matches(host, GOV_DOMAINS):
        return {"tier": "tier1_verified", "code": "A1", "label": LABELS["A1"], "kind": "kev" if "known-exploited" in u else "psirt"}
    if _host_matches(host, PSIRT_DOMAINS) and PSIRT_PATH.search(u):
        return {"tier": "tier1_verified", "code": "A1", "label": "Vendor PSIRT", "kind": "psirt"}
    if _host_matches(host, DB_DOMAINS, u):
        return {"tier": "tier2_discovered", "code": "A2", "label": LABELS["A2"], "kind": "github_advisory" if "github" in u else "nvd"}
    if vendor:  # a registered Tier-2 feed keeps the code it was registered with
        code = vendor.get("code") or "C3"
        return {"tier": vendor.get("tier", "tier2_discovered"), "code": code, "label": LABELS.get(code, code), "kind": "vetted_feed", "feed_id": vendor["id"]}
    if _host_matches(host, PRESS_DOMAINS):
        return {"tier": "tier2_discovered", "code": "C3", "label": LABELS["C3"], "kind": "open_web"}
    return {"tier": "tier2_discovered", "code": "D4", "label": LABELS["D4"], "kind": "open_web"}


# ------------------------------------------------------------------ registry


def _row_to_vendor(r: FeedSource) -> dict:
    return {"id": r.id, "name": r.name, "domains": r.domains or [], "feed": r.url, "feed_fallbacks": r.fallback_urls or [],
            "reliability": r.code[0] if r.code else "C", "kind": r.kind if r.kind == "kev_json" else "rss", "tier": r.tier, "code": r.code,
            "enabled": r.enabled, "builtin": r.builtin, "can_trigger_autorun": r.tier == "tier1_verified"}


def seed(db: Session) -> None:
    from .sources import BUILTIN_VENDORS

    have = {r.id for r in db.query(FeedSource).all()}
    now = datetime.now(timezone.utc)
    for v in BUILTIN_VENDORS:
        if v["id"] in have:
            continue
        db.add(FeedSource(id=v["id"], name=v["name"], url=v["feed"], kind=v.get("kind", "rss"), fallback_urls=v.get("feed_fallbacks", []),
                          domains=v.get("domains", []), tier="tier1_verified", code="A1" if v["id"] in GOV_IDS else "B2",
                          enabled=bool(v["feed"]), builtin=True, created_at=now))
    db.commit()


def refresh(db: Session) -> list[dict]:
    """Reload sources.VENDORS (in place) from the registry: enabled feeds, Tier-1 first."""
    from . import sources

    rows = db.query(FeedSource).filter(FeedSource.enabled.is_(True)).order_by(FeedSource.tier, FeedSource.name).all()
    sources.VENDORS[:] = [_row_to_vendor(r) for r in rows]
    return sources.VENDORS


def tier_of(vendor_id: str) -> str:
    from .sources import VENDORS

    v = next((x for x in VENDORS if x["id"] == vendor_id), None)
    return (v or {}).get("tier", "tier2_discovered")


def feed_dict(r: FeedSource, health: dict | None = None) -> dict:
    return {**_row_to_vendor(r), "url": r.url, "label": LABELS.get(r.code, r.code), "added_by": r.added_by, "promoted_by": r.promoted_by,
            "promoted_at": r.promoted_at.isoformat() if r.promoted_at else None, "health": health}
