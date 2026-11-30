"""Zero-Day Fast-Track: a CVE or product + description in, a Zero-Day Action Card out.

Cross-checks CISA KEV (ingested feed items, plus the live catalog when CVE enrichment is on), FIRST EPSS and NVD, maps
the threat to clients by technology stack and sector, picks the matching Attack Lab archetype and returns its stage
detections (Broad Sweep first, in all 12 dialects), workarounds and compromise-check steps.

Lookups are cache-first and never block on a dead upstream: each reports live | cache | stale | unavailable | disabled.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from . import attack_lab, source_registry
from .attack_lab_archetypes import ARCHETYPES, STAGE_IDS
from .attack_lab_gen import CVE_RE, gather, pick_archetype
from .config import get_settings
from .digest_view import client_impacts
from .models import FeedItem, Workspace
from .sectors import SECTOR_PROFILES, relevance

WORKAROUNDS = {
    "web_app_rce": ["Apply the vendor fix. Until then, put a WAF virtual patch in front of the vulnerable endpoint.",
                    "Restrict the application's admin and API paths to internal or VPN source addresses.",
                    "Run the application pool / service account with least privilege so a shell gains as little as possible."],
    "edge_device": ["Apply the vendor fix or interim mitigation from the advisory.",
                    "Remove internet exposure of the management interface; allow admin access only from a jump host.",
                    "After patching, rotate credentials, keys and session tokens stored on the appliance: assume they were read."],
    "phishing_clickfix": ["Block mshta.exe for standard users (AppLocker / WDAC) and enable the ASR rule for obfuscated scripts.",
                          "Disable the Run dialog for standard users (GPO: Remove Run menu from Start Menu).",
                          "Warn users: no legitimate CAPTCHA asks you to paste a command into Win+R."],
    "supply_chain": ["Block the trojanized installer's hash and download domain on proxy and EDR.",
                     "Allow software only from the vendor's official channel or your software portal.",
                     "Enforce WDAC / AppLocker rules for unsigned DLLs in user-writable folders."],
    "ransomware": ["Enforce phishing-resistant MFA on VPN and remote access; disable unused RDP exposure.",
                   "Turn on EDR tamper protection and restrict Defender exclusion changes to admins.",
                   "Confirm offline / immutable backups and test a restore."],
    "mobile_nfc": ["Block sideloading through MDM; require Play Protect / app-store installs only.",
                   "Alert on Accessibility and NFC-payment permission grants to non-allow-listed apps."],
    "identity_session": ["Revoke refresh tokens and sessions for affected users; re-register MFA if a device was added.",
                         "Enable token protection / Conditional Access binding and phishing-resistant MFA."],
}

COMPROMISE_CHECKS = {
    "web_app_rce": ["List files created under the web root since the disclosure date and compare them with the deployment package.",
                    "Search web logs for requests to the vulnerable endpoint from external IPs, then for follow-up requests to new scripts.",
                    "Run the Broad Sweep 'web server spawns a shell' query over at least the last 30 days.",
                    "Check the service account for new scheduled tasks, services or Run keys."],
    "edge_device": ["Run the vendor's integrity checker / IoC scanner if the advisory publishes one.",
                    "Pull appliance logs (admin logins, configuration changes, new local accounts) since the first exploitation date.",
                    "Look for outbound connections from the appliance that are not update or licensing servers.",
                    "Hunt internal hosts for logons using accounts or keys stored on the appliance."],
    "phishing_clickfix": ["Query RunMRU and explorer → mshta / PowerShell launches for the last 14 days.",
                          "Check browsers on affected hosts for credential theft and force password + session resets."],
    "supply_chain": ["Find every host that ran the installer (by hash or file name) and check for sideloaded DLLs next to it.",
                     "Look for scheduled tasks and Run keys pointing into AppData / ProgramData created after the install."],
    "ransomware": ["Hunt for remote-access tools, Defender tampering and LSASS access in the last 30 days.",
                   "Check domain controllers for new admin accounts and GPO changes."],
    "mobile_nfc": ["Review MDM app inventory for sideloaded APKs and Accessibility / NFC permission grants.",
                   "Ask the fraud team for contactless transactions far from the cardholder's phone."],
    "identity_session": ["Review IdP sign-ins for token reuse from new ASNs and new MFA device registrations.",
                         "Check endpoints of affected users for infostealer activity (browser launched with remote debugging)."],
}


def _cpe_line(c: dict) -> str:
    parts = (c.get("criteria") or "").split(":")
    vendor, product, ver = (parts[3:6] + ["", "", ""])[:3] if len(parts) > 5 else ("", c.get("criteria", ""), "")
    rng = [f">= {c['versionStartIncluding']}" if c.get("versionStartIncluding") else "",
           f"> {c['versionStartExcluding']}" if c.get("versionStartExcluding") else "",
           f"<= {c['versionEndIncluding']}" if c.get("versionEndIncluding") else "",
           f"< {c['versionEndExcluding']}" if c.get("versionEndExcluding") else ""]
    rng = ", ".join(r for r in rng if r)
    version = rng or ("" if ver in ("*", "-", "") else ver)
    return f"{vendor} {product} {version}".replace("_", " ").strip()


def _kev_from_feed(db: Session, cve: str) -> dict | None:
    f = db.query(FeedItem).filter(FeedItem.vendor_id == "cisa_kev", FeedItem.title.contains(cve)).first()
    if f is None:
        return None
    action = re.search(r"Required action:?\s*(.+?)(?:\s+Due|$)", f.summary or "", re.S)
    return {"listed": True, "date_added": f.published.date().isoformat() if f.published else None, "due_date": None,
            "required_action": action.group(1).strip() if action else None, "ransomware": None, "name": f.title.split(": ", 1)[-1],
            "source": "feed"}


def _lookups(db: Session, cve: str | None) -> dict:
    out = {"kev": None, "epss": None, "nvd": None, "status": {"kev": "disabled", "epss": "disabled", "nvd": "disabled"}}
    if not cve:
        out["status"] = {"kev": "no_cve", "epss": "no_cve", "nvd": "no_cve"}
        return out
    out["kev"] = _kev_from_feed(db, cve)
    if out["kev"]:
        out["status"]["kev"] = "feed"
    if not get_settings().cve_enrichment:
        return out
    from . import vulns

    try:
        with vulns._client() as client:
            cat, st = vulns.kev_catalog(db, client)
            out["status"]["kev"] = st if not out["kev"] or cat else out["status"]["kev"]
            item = ((cat or {}).get("items") or {}).get(cve)
            if item:
                out["kev"] = {"listed": True, **item, "source": "catalog"}
            scores, st = vulns.epss_lookup(db, [cve], client)
            out["epss"], out["status"]["epss"] = scores.get(cve), st
            nvd, st = vulns.nvd_lookup(db, cve, client)
            out["nvd"], out["status"]["nvd"] = (nvd if nvd and nvd.get("exists") else None), st
    except Exception:  # noqa: BLE001 - an upstream failure leaves the card usable with what we have
        pass
    return out


def _priority(kev: dict | None, epss: dict | None, cvss: float | None, clients: list[dict]) -> dict:
    reasons, level = [], "monitor"
    exposed = [c for c in clients if c["matched"]]
    if kev:
        reasons.append("Listed in CISA KEV: exploitation confirmed")
    if epss and epss.get("epss") is not None:
        reasons.append(f"EPSS {epss['epss'] * 100:.1f}% (percentile {epss.get('percentile', 0) * 100:.0f})")
    if cvss is not None:
        reasons.append(f"CVSS {cvss}")
    if exposed:
        reasons.append(f"{len(exposed)} client{'s' if len(exposed) > 1 else ''} run the affected technology")
    if kev or (epss and (epss.get("epss") or 0) >= 0.5) or ((cvss or 0) >= 9 and exposed):
        level = "act_now"
    elif (cvss or 0) >= 7 or (epss and (epss.get("percentile") or 0) >= 0.9) or exposed:
        level = "high"
    return {"level": level, "reasons": reasons or ["No exploitation or scoring data yet: treat as unverified"]}


def brief(db: Session, cve: str | None = None, product: str = "", description: str = "") -> dict:
    """ZeroDayBrief: the Zero-Day Action Card payload."""
    cve = (cve or "").strip().upper() or None
    if cve and not CVE_RE.fullmatch(cve):
        raise ValueError("Not a CVE id (CVE-YYYY-NNNN)")
    query = cve or f"{product} {description}".strip()
    facts = gather(db, query)
    if description:
        facts["texts"].append(description)
        facts["description"] = facts["description"] or description
    facts["product"] = product or facts["product"]
    look = _lookups(db, cve)
    nvd, kev, epss = look["nvd"], look["kev"], look["epss"]
    cvss = ((nvd or {}).get("cvss") or {}).get("score") or facts.get("cvss")
    if nvd:
        facts["cwes"] = list(dict.fromkeys(facts["cwes"] + (nvd.get("cwes") or [])))
        facts["description"] = facts["description"] or nvd.get("description", "")
    archetype = pick_archetype(facts)

    text = " ".join([facts["title"], facts["product"], facts["description"], *facts["texts"]])
    workspaces = db.query(Workspace).order_by(Workspace.name).all()
    matched = {i["workspace_id"]: i["matched"] for i in client_impacts({"articles": [{"title": facts["product"] or facts["title"],
                                                                                        "summary": text}]}, workspaces)}
    clients = []
    for w in workspaces:
        rel = relevance(getattr(w, "sector", None), text=text, actors=facts["actors"])
        clients.append({"workspace_id": w.id, "name": w.name, "color": w.color, "sector": getattr(w, "sector", None),
                        "sector_label": (SECTOR_PROFILES.get(getattr(w, "sector", None) or "") or {}).get("label"),
                        "matched": matched.get(w.id, []), "sector_score": rel["score"], "sector_band": rel["band"],
                        "platforms": list(w.platforms or []), "dialect": getattr(w, "dialect", None)})
    clients.sort(key=lambda c: (not c["matched"], -c["sector_score"], c["name"]))

    refs = []
    if cve:
        refs.append({"title": f"NVD: {cve}", "url": f"https://nvd.nist.gov/vuln/detail/{cve}"})
    if kev:
        refs.append({"title": "CISA Known Exploited Vulnerabilities catalog",
                     "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"})
    for r in (nvd or {}).get("references", [])[:8]:
        refs.append({"title": ", ".join(r.get("tags") or []) or "Reference", "url": r["url"]})
    refs += [r for r in facts["references"] if r["url"] not in {x["url"] for x in refs}]
    for r in refs:
        rel = source_registry.classify(r["url"], origin="nvd" if "nvd.nist.gov" in r["url"] else None)
        if "known-exploited" in r["url"]:
            rel = {**rel, "code": "A1", "label": "Official Advisory", "tier": "tier1_verified"}
        r.update(code=rel["code"], code_label=rel["label"], tier=rel["tier"])
    codes = sorted({r["code"] for r in refs})
    verified = bool(kev or nvd) or any(c[0] in "AB" for c in codes)

    if kev and kev.get("required_action"):  # the KEV feed sometimes carries mis-encoded curly quotes (U+FFFD)
        kev = {**kev, "required_action": kev["required_action"].replace(chr(0xFFFD), "'")}
    mitig = [{"text": kev["required_action"], "source": "CISA KEV"}] if kev and kev.get("required_action") else []
    mitig += [{"text": r["url"], "source": r["title"], "link": True} for r in refs
              if any(t in r["title"] for t in ("Mitigation", "Patch", "Vendor Advisory"))][:4]
    mitig += [{"text": t, "source": f"{ARCHETYPES[archetype]['label']} playbook"} for t in WORKAROUNDS.get(archetype, [])]

    entry = {"archetype": archetype, "stages": [{"stage": s} for s in STAGE_IDS]}
    detections = []
    for n, s in enumerate(entry["stages"], 1):
        dets, _ = attack_lab.render_stage(entry, s)
        detections += [{**d, "stage": s["stage"], "stage_no": n} for d in dets]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "query": {"cve": cve, "product": product, "description": description},
        "cve": cve, "title": (kev or {}).get("name") or facts["title"], "product": facts["product"] or (kev or {}).get("product") or "",
        "vendor": (kev or {}).get("vendor") or "", "description": facts["description"],
        "kev": kev, "epss": epss,
        "nvd": {k: nvd.get(k) for k in ("status", "published", "cvss", "cwes")} if nvd else None, "cvss": cvss,
        "lookups": look["status"], "priority": _priority(kev, epss, cvss, clients),
        "affected_versions": [_cpe_line(c) for c in (nvd or {}).get("cpes", [])][:12],
        "workarounds": mitig, "compromise_checks": COMPROMISE_CHECKS.get(archetype, []),
        "clients": clients, "archetype": {"id": archetype, "label": ARCHETYPES[archetype]["label"]},
        "references": refs[:10],
        "corroboration": {"state": "corroborated" if verified else "single_source_unverified", "codes": codes},
        "detections": detections,
    }
