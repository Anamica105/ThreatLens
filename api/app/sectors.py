"""Sector-first client model: SECTOR_PROFILES and the 0-100 Sector Relevance Score.

ThreatLens needs no client data to say how much a threat matters to a client: each workspace has a sector, region and
preferred query dialect, and every threat is scored against that sector's profile:

    explicit targeting   0-40   the threat names the sector as a target (40), or its text mentions the sector (20)
    actor history        0-35   actors/ransomware groups in the threat that historically target the sector (weight x 12)
    technology           0-25   an affected technology that is a common attack surface in the sector

Bands: >= 75 critical, >= 50 high, >= 25 moderate, else low. Every point carries the evidence that earned it.

The actor and technology lists are curated seed content from public reporting (vendor and government advisories up to
2026). They need periodic analyst review; edit SECTOR_PROFILES here.

A client inventory (Settings > Clients, optional) still upgrades Threat Radar to verified exposure / readiness, and
`telemetry_connector` is reserved for future live log ingestion (always null in this phase).
"""

from __future__ import annotations

import re

SECTORS = ["banking_finance", "energy_utilities", "healthcare", "technology_saas", "government", "retail"]
DIALECTS = ["spl", "kql", "sigma", "aql"]

SECTOR_PROFILES: dict[str, dict] = {
    "banking_finance": {
        "label": "Banking & Finance",
        "keywords": ["bank", "banking", "financial", "finance", "fintech", "credit union", "payment", "insurance", "brokerage"],
        "actors": [
            {"name": "Lazarus Group", "aliases": ["APT38", "BlueNoroff", "Diamond Sleet"], "kind": "apt", "weight": 3},
            {"name": "FIN7", "aliases": ["Carbanak", "Sangria Tempest"], "kind": "ecrime", "weight": 3},
            {"name": "Scattered Spider", "aliases": ["UNC3944", "Octo Tempest"], "kind": "ecrime", "weight": 2},
            {"name": "Cl0p", "aliases": ["TA505", "Lace Tempest"], "kind": "ransomware", "weight": 3},
            {"name": "LockBit", "aliases": [], "kind": "ransomware", "weight": 2},
            {"name": "ALPHV", "aliases": ["BlackCat"], "kind": "ransomware", "weight": 2},
        ],
        "technologies": [
            {"tag": "citrix-netscaler", "label": "Citrix NetScaler", "surface": "edge"},
            {"tag": "ivanti-connect-secure", "label": "Ivanti Connect Secure", "surface": "edge"},
            {"tag": "fortinet-fortigate", "label": "Fortinet FortiGate", "surface": "edge"},
            {"tag": "moveit-transfer", "label": "MOVEit Transfer", "surface": "web"},
            {"tag": "ms-exchange", "label": "Microsoft Exchange", "surface": "email"},
            {"tag": "ms-outlook", "label": "Microsoft Outlook", "surface": "email"},
            {"tag": "vmware-vcenter", "label": "VMware vCenter", "surface": "endpoint"},
            {"tag": "mitel-micollab", "label": "Mitel MiCollab", "surface": "edge"},
        ],
        "impact_drivers": [
            {"regulation": "DORA", "note": "Major ICT incidents reported to the competent authority within hours."},
            {"regulation": "PCI DSS", "note": "Cardholder-data exposure triggers forensic investigation and fines."},
            {"regulation": "NYDFS 500 / GLBA", "note": "72-hour notification and customer-data safeguards."},
        ],
    },
    "energy_utilities": {
        "label": "Energy & Utilities",
        "keywords": ["energy", "utility", "utilities", "electric", "power grid", "oil", "gas", "pipeline", "ics", "scada", "ot network"],
        "actors": [
            {"name": "Sandworm", "aliases": ["APT44", "Seashell Blizzard"], "kind": "apt", "weight": 3},
            {"name": "Volt Typhoon", "aliases": ["Vanguard Panda"], "kind": "apt", "weight": 3},
            {"name": "XENOTIME", "aliases": ["TEMP.Veles"], "kind": "apt", "weight": 3},
            {"name": "APT33", "aliases": ["Peach Sandstorm", "Elfin"], "kind": "apt", "weight": 2},
            {"name": "Black Basta", "aliases": [], "kind": "ransomware", "weight": 2},
            {"name": "Akira", "aliases": [], "kind": "ransomware", "weight": 1},
        ],
        "technologies": [
            {"tag": "fortinet-fortigate", "label": "Fortinet FortiGate", "surface": "edge"},
            {"tag": "ivanti-connect-secure", "label": "Ivanti Connect Secure", "surface": "edge"},
            {"tag": "citrix-netscaler", "label": "Citrix NetScaler", "surface": "edge"},
            {"tag": "vmware-vcenter", "label": "VMware vCenter", "surface": "endpoint"},
            {"tag": "drupal", "label": "Drupal (public web)", "surface": "web"},
            {"tag": "ms-outlook", "label": "Microsoft Outlook", "surface": "email"},
            {"tag": "siemens-scada", "label": "Siemens / Schneider OT", "surface": "ot"},
        ],
        "impact_drivers": [
            {"regulation": "NERC CIP", "note": "Bulk-electric-system incidents are reportable; OT segmentation evidence required."},
            {"regulation": "NIS2", "note": "Essential entity: 24-hour early warning, 72-hour notification."},
            {"regulation": "TSA Security Directives", "note": "Pipeline operators report incidents to CISA within 24 hours."},
        ],
    },
    "healthcare": {
        "label": "Healthcare",
        "keywords": ["healthcare", "hospital", "health", "medical", "clinic", "patient", "pharma", "ehr"],
        "actors": [
            {"name": "Rhysida", "aliases": [], "kind": "ransomware", "weight": 3},
            {"name": "ALPHV", "aliases": ["BlackCat"], "kind": "ransomware", "weight": 3},
            {"name": "Black Basta", "aliases": [], "kind": "ransomware", "weight": 3},
            {"name": "Qilin", "aliases": ["Agenda"], "kind": "ransomware", "weight": 3},
            {"name": "FIN12", "aliases": [], "kind": "ecrime", "weight": 3},
            {"name": "LockBit", "aliases": [], "kind": "ransomware", "weight": 2},
        ],
        "technologies": [
            {"tag": "citrix-netscaler", "label": "Citrix NetScaler", "surface": "edge"},
            {"tag": "connectwise-screenconnect", "label": "ConnectWise ScreenConnect", "surface": "edge"},
            {"tag": "ms-exchange", "label": "Microsoft Exchange", "surface": "email"},
            {"tag": "ms-outlook", "label": "Microsoft Outlook", "surface": "email"},
            {"tag": "vmware-vcenter", "label": "VMware vCenter", "surface": "endpoint"},
            {"tag": "mitel-micollab", "label": "Mitel MiCollab", "surface": "edge"},
            {"tag": "moveit-transfer", "label": "MOVEit Transfer", "surface": "web"},
        ],
        "impact_drivers": [
            {"regulation": "HIPAA / HITECH", "note": "Breach of PHI: notification to HHS and patients within 60 days."},
            {"regulation": "Patient safety", "note": "Downtime diverts ambulances and delays care; ransomware is a clinical risk."},
            {"regulation": "NHS DSPT / NIS2", "note": "Operator-of-essential-service reporting obligations."},
        ],
    },
    "technology_saas": {
        "label": "Technology / SaaS",
        "keywords": ["saas", "software", "technology", "cloud provider", "developer", "it services", "msp", "supply chain"],
        "actors": [
            {"name": "APT29", "aliases": ["Midnight Blizzard", "Cozy Bear"], "kind": "apt", "weight": 3},
            {"name": "Scattered Spider", "aliases": ["UNC3944", "Octo Tempest"], "kind": "ecrime", "weight": 3},
            {"name": "APT41", "aliases": ["Brass Typhoon", "Wicked Panda"], "kind": "apt", "weight": 3},
            {"name": "UNC5537", "aliases": ["ShinyHunters"], "kind": "ecrime", "weight": 3},
            {"name": "Lapsus$", "aliases": ["DEV-0537", "Strawberry Tempest"], "kind": "ecrime", "weight": 2},
        ],
        "technologies": [
            {"tag": "okta", "label": "Okta", "surface": "identity"},
            {"tag": "ms-entra", "label": "Microsoft Entra ID", "surface": "identity"},
            {"tag": "jetbrains-teamcity", "label": "JetBrains TeamCity", "surface": "saas"},
            {"tag": "atlassian-confluence", "label": "Atlassian Confluence", "surface": "saas"},
            {"tag": "gitlab", "label": "GitLab", "surface": "saas"},
            {"tag": "snowflake", "label": "Snowflake", "surface": "saas"},
            {"tag": "ms-outlook", "label": "Microsoft Outlook", "surface": "email"},
        ],
        "impact_drivers": [
            {"regulation": "SOC 2 / ISO 27001", "note": "Customer-trust commitments; incidents surface in audits and contracts."},
            {"regulation": "SEC 8-K Item 1.05", "note": "Material incidents disclosed within four business days (US listed)."},
            {"regulation": "Supply-chain blast radius", "note": "A compromise can propagate to every downstream customer."},
        ],
    },
    "government": {
        "label": "Government",
        "keywords": ["government", "ministry", "federal", "agency", "public sector", "municipal", "defense", "defence", "embassy"],
        "actors": [
            {"name": "APT28", "aliases": ["Fancy Bear", "Forest Blizzard"], "kind": "apt", "weight": 3},
            {"name": "APT29", "aliases": ["Midnight Blizzard", "Cozy Bear"], "kind": "apt", "weight": 3},
            {"name": "Volt Typhoon", "aliases": ["Vanguard Panda"], "kind": "apt", "weight": 3},
            {"name": "APT40", "aliases": ["Gingham Typhoon"], "kind": "apt", "weight": 3},
            {"name": "Salt Typhoon", "aliases": ["GhostEmperor"], "kind": "apt", "weight": 2},
            {"name": "Turla", "aliases": ["Secret Blizzard"], "kind": "apt", "weight": 2},
        ],
        "technologies": [
            {"tag": "ivanti-connect-secure", "label": "Ivanti Connect Secure", "surface": "edge"},
            {"tag": "citrix-netscaler", "label": "Citrix NetScaler", "surface": "edge"},
            {"tag": "cisco-asa", "label": "Cisco ASA", "surface": "edge"},
            {"tag": "ms-exchange", "label": "Microsoft Exchange", "surface": "email"},
            {"tag": "ms-outlook", "label": "Microsoft Outlook", "surface": "email"},
            {"tag": "sharepoint", "label": "Microsoft SharePoint", "surface": "web"},
            {"tag": "vmware-vcenter", "label": "VMware vCenter", "surface": "endpoint"},
            {"tag": "drupal", "label": "Drupal (public web)", "surface": "web"},
            {"tag": "mitel-micollab", "label": "Mitel MiCollab", "surface": "edge"},
        ],
        "impact_drivers": [
            {"regulation": "CISA BOD / Emergency Directives", "note": "KEV deadlines are binding for US federal civilian agencies."},
            {"regulation": "FISMA / FedRAMP", "note": "Incident reporting to US-CERT within one hour of identification."},
            {"regulation": "NIS2", "note": "Public-administration entities in scope in most EU member states."},
        ],
    },
    "retail": {
        "label": "Retail",
        "keywords": ["retail", "e-commerce", "ecommerce", "store", "merchant", "hospitality", "point-of-sale", "pos", "checkout"],
        "actors": [
            {"name": "FIN7", "aliases": ["Carbanak", "Sangria Tempest"], "kind": "ecrime", "weight": 3},
            {"name": "Scattered Spider", "aliases": ["UNC3944", "Octo Tempest"], "kind": "ecrime", "weight": 3},
            {"name": "Magecart", "aliases": [], "kind": "ecrime", "weight": 3},
            {"name": "DragonForce", "aliases": [], "kind": "ransomware", "weight": 3},
            {"name": "FIN8", "aliases": ["Syssphinx"], "kind": "ecrime", "weight": 2},
            {"name": "LockBit", "aliases": [], "kind": "ransomware", "weight": 2},
        ],
        "technologies": [
            {"tag": "adobe-commerce", "label": "Adobe Commerce / Magento", "surface": "web"},
            {"tag": "drupal", "label": "Drupal (public web)", "surface": "web"},
            {"tag": "wordpress", "label": "WordPress / WooCommerce", "surface": "web"},
            {"tag": "citrix-netscaler", "label": "Citrix NetScaler", "surface": "edge"},
            {"tag": "ms-outlook", "label": "Microsoft Outlook", "surface": "email"},
            {"tag": "salesforce", "label": "Salesforce", "surface": "saas"},
        ],
        "impact_drivers": [
            {"regulation": "PCI DSS", "note": "Skimming or POS compromise triggers card-brand forensic requirements."},
            {"regulation": "GDPR / CCPA", "note": "Customer-data breaches: 72-hour notification (GDPR), consumer rights (CCPA)."},
            {"regulation": "Revenue continuity", "note": "Checkout or stores offline during peak trading periods."},
        ],
    },
}

# Generic placeholders for hunt packs (sector-only clients): what the client substitutes with its own index / table.
PLACEHOLDERS: dict[str, dict[str, str]] = {
    "vcenter": {"spl": "index=<your_vcenter_index>", "kql": "<YourVCenterSyslogTable>", "aql": "<your_vcenter_log_source>"},
    "web_access": {"spl": "index=<your_web_index>", "kql": "W3CIISLog", "aql": "<your_web_log_source>"},
    "waf": {"spl": "index=<your_waf_index>", "kql": "<YourWafTable>", "aql": "<your_waf_log_source>"},
    "mitel_appliance": {"spl": "index=<your_micollab_index>", "kql": "<YourMiCollabSyslogTable>", "aql": "<your_micollab_log_source>"},
    "firewall": {"spl": "index=<your_firewall_index>", "kql": "CommonSecurityLog", "aql": "<your_firewall_log_source>"},
    "edr_process": {"spl": "index=<your_edr_index>", "kql": "DeviceProcessEvents", "aql": "<your_edr_log_source>"},
    "edr_network": {"spl": "index=<your_edr_index>", "kql": "DeviceNetworkEvents", "aql": "<your_edr_log_source>"},
    "email_trace": {"spl": "index=<your_email_index>", "kql": "EmailEvents", "aql": "<your_email_log_source>"},
    "windows_security": {"spl": "index=<your_wineventlog_index>", "kql": "SecurityEvent", "aql": "<your_windows_log_source>"},
    "linux_process": {"spl": "index=<your_linux_index>", "kql": "Syslog", "aql": "<your_linux_log_source>"},
    "proxy": {"spl": "index=<your_proxy_index>", "kql": "<YourProxyTable>", "aql": "<your_proxy_log_source>"},
    "mobile_mdm": {"spl": "index=<your_mdm_index>", "kql": "<YourMdmTable>", "aql": "<your_mdm_log_source>"},
}

INDUSTRY_TO_SECTOR = [
    (re.compile(r"bank|financ|insur|fintech|payment", re.I), "banking_finance"),
    (re.compile(r"energ|utilit|oil|gas|power|electric", re.I), "energy_utilities"),
    (re.compile(r"health|hospital|medic|pharma", re.I), "healthcare"),
    (re.compile(r"tech|saas|software|it services|msp", re.I), "technology_saas"),
    (re.compile(r"gov|public|federal|ministry|defen", re.I), "government"),
    (re.compile(r"retail|commerce|hospitality|consumer", re.I), "retail"),
]


def sector_for_industry(industry: str) -> str | None:
    return next((s for rx, s in INDUSTRY_TO_SECTOR if rx.search(industry or "")), None)


def dialect_for_platforms(platforms: list[str]) -> str:
    p = platforms or []
    if "spl" in p:
        return "spl"
    if any(x.startswith("kql") for x in p):
        return "kql"
    if "aql" in p:
        return "aql"
    return "sigma"


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip()


def band(score: int) -> str:
    return "critical" if score >= 75 else "high" if score >= 50 else "moderate" if score >= 25 else "low"


def relevance(sector: str | None, *, text: str = "", target_sectors: list[str] | None = None, actors: list[str] | None = None,
              technologies: list[str] | None = None) -> dict:
    """0-100 Sector Relevance Score with the evidence behind every point."""
    prof = SECTOR_PROFILES.get(sector or "")
    if prof is None:
        return {"sector": sector, "score": 0, "band": "low", "factors": [], "note": "No sector set for this client"}
    factors = []
    t = f" {_norm(text)} "
    if sector in (target_sectors or []):
        factors.append({"kind": "explicit_targeting", "points": 40, "evidence": f"Reporting names {prof['label']} as a target"})
    else:
        kw = next((k for k in prof["keywords"] if re.search(rf" {re.escape(_norm(k))}(s|es)? ", t)), None)
        if kw:
            factors.append({"kind": "explicit_targeting", "points": 20, "evidence": f"Reporting mentions “{kw}”"})
    names = {_norm(a) for a in actors or []}
    actor_pts, hits = 0, []
    for a in prof["actors"]:
        if names & {_norm(a["name"]), *(_norm(x) for x in a["aliases"])}:
            actor_pts += a["weight"] * 12
            hits.append(a["name"])
    if hits:
        factors.append({"kind": "actor_history", "points": min(35, actor_pts),
                        "evidence": f"{', '.join(hits)} historically target{'s' if len(hits) == 1 else ''} {prof['label']}"})
    tech = [x for x in prof["technologies"] if x["tag"] in set(technologies or [])]
    if tech:
        factors.append({"kind": "technology", "points": 25,
                        "evidence": f"{', '.join(x['label'] for x in tech)} is a common {tech[0]['surface']} attack surface in {prof['label']}"})
    score = min(100, sum(f["points"] for f in factors))
    return {"sector": sector, "sector_label": prof["label"], "score": score, "band": band(score), "factors": factors}


def rationale(rel: dict, threat_title: str) -> str:
    prof = SECTOR_PROFILES.get(rel.get("sector") or "")
    if not prof:
        return "Set this client's sector to get a sector impact rationale."
    if not rel["factors"]:
        return (f"No sector-specific signal links {threat_title} to {prof['label']}: no targeting, actor history or "
                f"sector-typical technology in the reporting. Hunt only if the affected technology is deployed.")
    parts = [f["evidence"] for f in rel["factors"]]
    drivers = "; ".join(f"{d['regulation']}: {d['note'].rstrip('.')}" for d in prof["impact_drivers"][:2])
    return f"{'. '.join(parts)}. Why it matters in {prof['label']}: {drivers}"
