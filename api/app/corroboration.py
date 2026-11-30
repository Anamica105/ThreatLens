"""Corroboration gate (read time, like the IoC lifecycle).

Every research source gets a reliability tier + NATO code (app/source_registry.classify). Then:
  * an IoC whose sources are ALL low-trust (D4 / E5 / F6) and has no Tier-1, NVD or PSIRT confirmation is
    `quarantined`: kept in the record, left out of default SIEM exports and IoC retro-hunts,
  * a claim backed only by low-trust sources is flagged single-source,
  * the record gets `corroboration` {state, codes, quarantined_iocs, unverified_claims} which drives the amber
    "Single-Source Unverified — Verify Before Hunting" banner.
Computed keys are stripped before a record is saved (ioc_lifecycle.strip).
"""

from __future__ import annotations

from .source_registry import LABELS, LOW_TRUST_LETTERS, TRUSTED_LETTERS, classify

RECORDED = {"A": "A1", "B": "B2", "C": "C3", "D": "D4", "E": "E5"}

SOURCE_KEYS = ("tier", "code", "code_label", "source_kind")


def source_codes(sources: list[dict]) -> dict[str, dict]:
    from .sources import vendor_for_url

    out = {}
    for s in sources or []:
        url = s.get("url") or ""
        letter = (s.get("reliability") or "")[:1].upper()
        if not url and s.get("origin") != "seed_text" and letter in RECORDED:
            # no URL to judge (older records, manually added sources): keep the reliability already recorded on it
            code = RECORDED[letter]
            out[s.get("id")] = {"tier": "tier1_verified" if letter in TRUSTED_LETTERS else "tier2_discovered", "code": code,
                                "label": LABELS.get(code, code), "kind": "recorded"}
            continue
        # an NVD entry found by Tier-2 discovery is a database record (A2), even though the KEV feed links to NVD pages
        vendor = vendor_for_url(url) if url and s.get("origin") != "nvd" else None
        out[s.get("id")] = classify(url, vendor, s.get("origin"))
    return out


def _low(r: dict) -> bool:
    """Low trust = D / E / F code, except the analyst's own seed text (the analyst vouches for what they pasted)."""
    return r["kind"] != "seed" and r["code"][0] in LOW_TRUST_LETTERS


def low_trust_sids(sources: list[dict]) -> set[str]:
    return {sid for sid, r in source_codes(sources).items() if _low(r)}


def keep_for_hunt(sids: list[str] | set[str], low: set[str]) -> bool:
    """An indicator is hunted unless every source that reported it is low-trust (no sources at all = analyst-added)."""
    sids = list(sids or [])
    return not sids or any(s not in low for s in sids)


def annotate(rec: dict) -> dict:
    codes = source_codes(rec.get("sources", []))
    for s in rec.get("sources", []) or []:
        r = codes.get(s.get("id"))
        if r:
            s.update(tier=r["tier"], code=r["code"], code_label=r["label"], source_kind=r["kind"])
    quarantined = 0
    for i in rec.get("iocs", []) or []:
        sids = [x for x in i.get("source_ids", []) if x in codes]
        letters = {codes[x]["code"][0] for x in sids}
        if sids and all(_low(codes[x]) for x in sids):
            i["corroboration"] = {"state": "single_source_unverified", "codes": sorted({codes[x]["code"] for x in sids})}
            if i.get("state", "active") == "active":
                i["state"] = "quarantined"
                quarantined += 1
        elif sids:
            i["corroboration"] = {"state": "corroborated" if letters & TRUSTED_LETTERS else "unverified",
                                  "codes": sorted({codes[x]["code"] for x in sids})}
    unverified_claims = 0
    for c in rec.get("claims", []) or []:
        sids = [x for x in c.get("source_ids", []) if x in codes]
        if sids and all(_low(codes[x]) for x in sids):
            c["single_source_unverified"] = True
            unverified_claims += 1
    all_codes = sorted({r["code"] for sid, r in codes.items() if r["kind"] != "seed"})
    trusted = any(c[0] in TRUSTED_LETTERS for c in all_codes)
    unverified = bool(quarantined or unverified_claims or (all_codes and not trusted))
    rec["corroboration"] = {"state": "single_source_unverified" if unverified else "corroborated",
                            "codes": all_codes, "tier1_sources": sum(1 for r in codes.values() if r["tier"] == "tier1_verified"),
                            "quarantined_iocs": quarantined, "unverified_claims": unverified_claims}
    return rec


def strip(rec: dict) -> dict:
    rec.pop("corroboration", None)
    for s in rec.get("sources", []) or []:
        for k in SOURCE_KEYS:
            s.pop(k, None)
    for i in rec.get("iocs", []) or []:
        i.pop("corroboration", None)
    for c in rec.get("claims", []) or []:
        c.pop("single_source_unverified", None)
    return rec
