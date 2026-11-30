"""Persona-tailored exports from the same grounded record (spec: "three audience-specific views").

  ciso_brief       business and sector risk, regulatory impact, remediation priority; no queries or raw indicators
  soc_hunt_pack    dialect-mapped hunt queries, prerequisites / coverage gaps, false-positive notes, ACTIVE IoCs only
  it_remediation   affected software and versions, CVE CVSS / KEV / EPSS, vendor patches, workarounds, owners

All three read the export view model (context.build), so TLP handling, branding, client field mappings and the IoC
lifecycle filter (expired / suppressed indicators never exported) are the same as for the full report.
"""

from __future__ import annotations

import re

from ..radar import TECHNOLOGIES
from ..sectors import SECTOR_PROFILES, relevance, sector_for_industry

PERSONAS = {
    "ciso_brief": {"label": "CISO / Executive Brief", "audience": "Executive leadership"},
    "soc_hunt_pack": {"label": "SOC Analyst Hunt Pack", "audience": "SOC analysts and threat hunters"},
    "it_remediation": {"label": "IT Remediation Advisory", "audience": "IT operations and system owners"},
}
WORKAROUND = re.compile(r"\b(workaround|mitigat|disable|restrict|block|isolate|rotate|segment)\w*", re.I)


def _tech_tags(rec: dict) -> list[str]:
    text = " ".join([*(rec.get("affected_technologies") or []),
                     *(p for v in rec.get("vulnerabilities", []) for p in v.get("affected_products", []))]).lower()
    return [t for t, d in TECHNOLOGIES.items() if any(k in text for k in d["keywords"])]


def _priority(rec: dict) -> dict:
    """Remediation priority from severity, KEV and exploitation evidence."""
    sev = (rec.get("severity") or "medium").lower()
    kev = any(v.get("kev_added") for v in rec.get("vulnerabilities", []))
    if sev == "critical" or (kev and sev == "high"):
        return {"level": "P1", "label": "Act within 48 hours", "why": "Critical severity" + (" and listed in CISA KEV" if kev else "")}
    if sev == "high" or kev:
        return {"level": "P2", "label": "Act within 7 days", "why": "High severity" if sev == "high" else "Listed in CISA KEV"}
    return {"level": "P3", "label": "Plan within 30 days", "why": f"{sev.title()} severity"}


def build(vm: dict, persona: str) -> dict:
    rec, ws = vm["rec"], vm["ws"]
    sector = getattr(ws, "sector", None) if ws else None
    target_sectors = [s for s in (sector_for_industry(i.get("industry", "")) for i in rec.get("industries", [])) if s]
    rel = relevance(sector, text=f"{rec.get('executive_summary', '')} {(rec.get('impact') or {}).get('business_impact', '')}",
                    target_sectors=target_sectors, actors=[a["name"] for a in rec.get("threat_actors", [])]
                    + [al for a in rec.get("threat_actors", []) for al in a.get("aliases", [])], technologies=_tech_tags(rec)) if sector else None
    recs = rec.get("recommendations", [])
    vulns = rec.get("vulnerabilities", [])
    opps = {o.get("id") or o.get("behaviour_ref"): o for o in rec.get("detection_opportunities", [])}
    queries = [q for q in vm["hunt_queries"] if q.get("origin") != "reference"]
    dialect = getattr(ws, "dialect", None) if ws else None
    if dialect:
        want = {"spl": ("spl",), "kql": ("kql_sentinel", "kql_defender"), "aql": ("aql",), "sigma": ("sigma",)}[dialect]
        preferred = [q for q in queries if q.get("platform") in want]
        queries = preferred or queries
    return {
        **vm, "persona": persona, "persona_meta": PERSONAS[persona], "priority": _priority(rec),
        "sector": rel, "sector_profile": SECTOR_PROFILES.get(sector or ""), "target_sectors": [SECTOR_PROFILES[s]["label"] for s in dict.fromkeys(target_sectors)],
        "immediate": [r for r in recs if r.get("horizon") == "immediate"],
        "short_term": [r for r in recs if r.get("horizon") == "short_term"],
        "strategic": [r for r in recs if r.get("horizon") == "strategic"],
        "workarounds": [r for r in recs if WORKAROUND.search(r.get("action", "")) and not re.search(r"\b(patch|update|upgrade)\b", r.get("action", ""), re.I)],
        "vulns": vulns, "kev_count": sum(1 for v in vulns if v.get("kev_added")),
        "pack_queries": queries[:40], "dialect": dialect,
        "fp_notes": [{"title": o.get("title"), "note": o.get("fp_notes")} for o in opps.values() if o.get("fp_notes")],
        "prereqs": rec.get("log_sources_required", []),
        "active_iocs": sorted(rec.get("iocs", []), key=lambda i: -i.get("confidence", 0)),
    }
