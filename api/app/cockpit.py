"""Hunter's Cockpit payloads for Threat Radar threats: 3-bullet hunt brief, prerequisites checklist, source reliability
and stage detections (Precision Query Engine, 12 dialects x Broad / Strict).

Radar threats carry hand-written SPL / KQL / Sigma templates; the cockpit adds Sigma-canonical detections for every
tool from the matching Attack Lab archetype (the operationalized walkthrough's own archetype when there is one).
Reliability reads caches only (KEV status from the threat, EPSS from the enrichment cache): opening a card never
waits on the network.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from . import attack_lab
from .attack_lab_archetypes import ARCHETYPES, STAGE_IDS, STAGE_LABELS
from .attack_lab_gen import pick_archetype
from .models import ActiveThreat, AttackLabEntry


def _archetype(db: Session, t: ActiveThreat) -> str:
    d = t.detail or {}
    slug = (d.get("source") or {}).get("attack_lab")
    if slug:
        e = attack_lab.BY_SLUG.get(slug)
        if e is None:
            row = db.get(AttackLabEntry, slug)
            e = (row.data or {}) if row is not None else None
        if e and e.get("archetype") in ARCHETYPES:
            return e["archetype"]
    facts = {"query": t.title, "title": t.title, "product": " ".join(x.get("tag", "") if isinstance(x, dict) else str(x) for x in t.affected_technologies or []),
             "description": d.get("attacker_capability", ""), "cwes": [], "cves": list(t.cves or []), "malware": [],
             "texts": [d.get("blast_radius_summary", ""), " ".join(d.get("attack_vectors", []))]}
    return pick_archetype(facts)


def _epss(db: Session, cves: list[str]) -> dict | None:
    from .vulns import _cache_get

    for c in cves:
        cached, _ = _cache_get(db, f"epss:{c}")
        if cached and cached.get("score"):
            return {**cached["score"], "cve": c}
    return None


def stage_detections(archetype: str) -> list[dict]:
    entry = {"archetype": archetype}
    out = []
    for n, sid in enumerate(STAGE_IDS, 1):
        dets, _ = attack_lab.render_stage(entry, {"stage": sid})
        out += [{**x, "stage": sid, "stage_no": n, "stage_label": STAGE_LABELS[sid]} for x in dets]
    return out


def for_threat(db: Session, t: ActiveThreat) -> dict:
    from .radar import LOG_CATEGORIES

    d = t.detail or {}
    arch = _archetype(db, t)
    kev = "cisa_kev" in (t.exploitation_status or [])
    brief = [
        f"{t.title}: {d.get('attacker_capability') or 'see attack vectors'}.",
        d.get("business_risk") or d.get("blast_radius_summary") or "Business impact not yet assessed.",
        f"Fix: {d['fix']}" if d.get("fix") else f"Hunt it as a {ARCHETYPES[arch]['label']} chain, entry point first.",
    ]
    prereq = []
    for r in d.get("required_telemetry", []):
        label = LOG_CATEGORIES.get(r.get("category"), r.get("category"))
        label = label.get("label", r.get("category")) if isinstance(label, dict) else label
        src = f" ({', '.join(r['sourcetypes'][:3])})" if r.get("sourcetypes") else ""
        prereq.append(f"{'Required' if r.get('required') else 'Helpful'}: {label}{src}")
    prereq += [p for p in d.get("prerequisites", []) if isinstance(p, str)]
    codes = (["A1"] if kev else []) + (["A2"] if t.cves else [])
    return {
        "threat_id": t.id, "archetype": {"id": arch, "label": ARCHETYPES[arch]["label"]}, "brief": brief, "prerequisites": prereq,
        "reliability": {"codes": codes, "kev": {"listed": True, "date_added": d.get("kev_added"), "due_date": d.get("kev_due")} if kev else None,
                        "epss": _epss(db, list(t.cves or [])), "corroborated": bool(codes)},
        "detections": stage_detections(arch),
    }
