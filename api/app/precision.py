"""Precision Query Engine: one Sigma-canonical detection, transpiled deterministically to 12 dialects in two variants.

A detection is the neutral spec (detection.py) plus metadata. From it:
  * Broad Sweep: the anchor conditions only (process lineage, the requested path, the target file / key). For first-pass
    hunting across a whole estate; expect noise.
  * Strict: every condition plus exclusions (`negate: true`). For alerting / triage.
Both variants render through detection.render_query (pySigma for SPL / KQL / ES|QL, the built-in translator for the
rest) and to_sigma (the canonical form). Every query is linted. Each dialect card carries Telemetry & Field Gotchas:
the log source, its prerequisites (GPO / Sysmon / agent) and field-mapping notes, including any condition the dialect
cannot express (dropped, never silently).

Dialect ids stay short (cql, s1ql, aql …); display names live in detection.PLATFORMS and web/src/lib/dialects.ts.
"""

from __future__ import annotations

import copy

from . import detection as d

DIALECTS = ["spl", "kql_sentinel", "kql_defender", "cql", "s1ql", "aql", "eql", "esql", "xql", "yaral", "sumo", "sigma"]

# Conditions that make a hunt narrower; Broad Sweep drops them (when an anchor condition remains).
NARROWING = {
    "process_creation": {"command_line"},
    "web": {"referer", "user_agent", "src_ip"},
    "file_event": {"image"},
    "registry": {"details", "image"},
}

PREREQUISITES = {
    "process_creation": ["Command-line capture: enable 'Include command line in process creation events' (GPO: Computer Configuration > "
                         "Administrative Templates > System > Audit Process Creation) with Audit Process Creation (4688), or deploy Sysmon EID 1."],
    "file_event": ["Sysmon EID 11 (FileCreate) with a config that does not filter the target folder, or EDR file telemetry."],
    "web": ["IIS W3C logging with cs-method, cs-uri-stem, cs(Referer) and cs(User-Agent) enabled, forwarded to the SIEM. "
            "EDRs do not see HTTP request content."],
    "network": ["Sysmon EID 3 or EDR network telemetry. Firewall flow logs carry no process name."],
    "dns": ["Sysmon EID 22 (DNSQuery) or EDR DNS telemetry; DNS server analytic logs show the resolver, not the process."],
    "registry": ["Sysmon EID 12/13/14 with the key path included in the Sysmon config, or EDR registry telemetry."],
    "file_hash": ["Sysmon hashing with SHA256 in HashAlgorithms, or EDR file hashes."],
    "scheduled_task": ["Audit Other Object Access Events (4698) and, for GPO edits, Directory Service Changes (5136)."],
}

FIELD_NOTES = {
    "spl": ["Sysmon fields via the Splunk Add-on for Sysmon. Adjust index= and sourcetype to your environment."],
    "kql_sentinel": ["When pySigma maps the rule it uses ASIM parsers (imProcessCreate, imFileEvent …). The built-in fallback reads "
                     "SecurityEvent 4688, where NewProcessName / ParentProcessName are full paths (ParentProcessName needs Windows 10 / Server 2016+)."],
    "kql_defender": ["FileName / InitiatingProcessFileName hold base names; FolderPath holds the full path. Advanced Hunting keeps 30 days."],
    "cql": ["Falcon ProcessRollup2: FileName / ParentBaseFileName are base names, ImageFileName the full path. Regex matches are case-insensitive (/…/i)."],
    "s1ql": ["S1QL 2.0 only (no 1.0 SrcProcName / TgtProcCmdLine syntax). In a Process Creation event tgt.process.* is the new process and "
             "src.process.* its parent.",
             "S1QL 2.0 has no endswith / startswith operator: ThreatLens matches the distinctive part with contains:anycase, slightly broader "
             "than the Sigma rule."],
    "aql": ["Sysmon custom event properties (ParentImage, Image, Process CommandLine, TargetObject …) must exist in your DSM; names vary by DSM. "
            "Restrict LAST n DAYS searches with a log source group."],
    "eql": ["Run in Kibana Security > Timelines (EQL tab) or as an EQL rule over logs-endpoint.events.* (Elastic Defend). process.name is the "
            "base name; process.executable the full path. EQL ':' matches are case-insensitive."],
    "esql": ["Elastic Defend data streams (logs-endpoint.events.*). pySigma output uses the ECS *.caseless multi-fields."],
    "xql": ["Cortex XDR agent telemetry (xdr_data). *_image_name fields are base names; matching is lower-cased."],
    "yaral": ["UDM-normalised events: the Windows / EDR parser must populate principal.process and target.process."],
    "sumo": ["Adjust _sourceCategory to your Sysmon source. Field names assume Sysmon EventData fields at the top level after json auto "
             "(or a Field Extraction Rule)."],
    "sigma": ["Canonical rule. Convert with sigma-cli / pySigma for any backend not listed; validate against your field-mapping pipeline."],
}

# S1QL 2.0 fields not confirmed against public documentation (Cloud Funnel parser samples confirm the process fields).
S1QL_UNVERIFIED = {"event.dns.request", "dst.ip.address", "registry.keyPath", "registry.value", "tgt.file.path", "tgt.file.sha256"}


def _positive(spec: dict) -> list[dict]:
    return [c for c in spec.get("conditions", []) if not c.get("negate")]


def variants(spec: dict) -> dict:
    """{"broad": spec, "strict": spec, "same": bool}. Anchors marked `anchor: true` win; otherwise NARROWING decides."""
    cat = spec.get("category", "process_creation")
    pos = _positive(spec)
    anchors = [c for c in pos if c.get("anchor")]
    if not anchors:
        narrowing = NARROWING.get(cat, set())
        anchors = [c for c in pos if c["field"] not in narrowing] or pos[:1]
    broad = {"category": cat, "conditions": copy.deepcopy(anchors)}
    strict = {"category": cat, "conditions": copy.deepcopy(spec.get("conditions", []))}
    return {"broad": broad, "strict": strict, "same": len(anchors) == len(spec.get("conditions", []))}


def _fit(spec: dict, platform: str) -> tuple[dict | None, list[str]]:
    """Drop conditions a dialect cannot express (with a note) as long as a positive condition remains."""
    cat = spec.get("category")
    if platform == "sigma":
        return spec, []
    fields = d.F.get(cat, {}).get(platform, {})
    if d.BASE.get(cat, {}).get(platform) is None:
        return None, []
    keep, notes = [], []
    for c in spec["conditions"]:
        if c["field"] in fields:
            keep.append(c)
        else:
            notes.append(f"{c['field'].replace('_', ' ')} is not available in this dialect: "
                         f"{'exclusion' if c.get('negate') else 'condition'} '{', '.join(c['values'])}' is not enforced here.")
    if not any(not c.get("negate") for c in keep):
        return None, notes
    return {**spec, "conditions": keep}, notes


def summary(spec: dict) -> str:
    parts = []
    for c in spec.get("conditions", []):
        v = " | ".join(c["values"][:4]) + (" …" if len(c["values"]) > 4 else "")
        parts.append(f"{'NOT ' if c.get('negate') else ''}{c['field'].replace('_', ' ')} {c.get('op', 'equals')} {v}")
    return " AND ".join(parts)


def gotchas(category: str, platform: str, extra: list[str] | None = None, spec: dict | None = None) -> list[dict]:
    out = [{"kind": "log_source", "text": d.LOG_SOURCES.get(category, {}).get(platform) or "—"}]
    out += [{"kind": "prerequisite", "text": t} for t in PREREQUISITES.get(category, [])]
    out += [{"kind": "field_mapping", "text": t} for t in FIELD_NOTES.get(platform, [])]
    if platform == "s1ql" and spec:
        used = {d.F.get(category, {}).get("s1ql", {}).get(c["field"]) for c in spec.get("conditions", [])}
        unverified = sorted(f for f in used if f in S1QL_UNVERIFIED)
        if unverified:
            out.append({"kind": "verify", "text": f"S1QL 2.0 field{'s' if len(unverified) > 1 else ''} {', '.join(unverified)} not confirmed "
                                                  "against public SentinelOne documentation: check the Deep Visibility field list before deploying."})
    out += [{"kind": "field_mapping", "text": t} for t in (extra or [])]
    return out


def _render(spec: dict, platform: str, days: int, title: str, rule_id: str, techniques: list[str], fp: str, level: str) -> tuple[dict | None, list[str]]:
    fitted, notes = _fit(spec, platform)
    if fitted is None:
        return None, notes
    if platform == "sigma":
        body, engine = d.to_sigma(title, fitted, rule_id, techniques, fp, level), "sigma"
    else:
        r = d.render_query(fitted, platform, days, title)
        if r is None:
            return None, notes
        body, engine = r["body"], r["engine"]
    issues = d.lint(platform, body)
    return {"body": body, "engine": engine, "lint": issues}, notes


def build(det: dict, platforms: list[str] | None = None, days: int = 30) -> dict:
    """A Detection with Broad / Strict queries for each dialect. `det`: {id, title, spec, techniques?, fp_notes?, level?}."""
    spec = det["spec"]
    cat = spec.get("category", "process_creation")
    v = variants(spec)
    rid, title = det.get("id", "DET"), det.get("title", "ThreatLens detection")
    techniques, fp = list(det.get("techniques") or []), det.get("fp_notes") or ""
    queries: dict[str, dict] = {}
    for p in platforms or DIALECTS:
        broad, nb = _render(v["broad"], p, days, f"{title} (broad)", f"{rid}-broad", techniques, fp, "medium")
        strict, ns = _render(v["strict"], p, days, title, rid, techniques, fp, det.get("level", "high"))
        queries[p] = {"broad": broad, "strict": strict,
                      "unsupported": None if (broad or strict) else (d.LOG_SOURCES.get(cat, {}).get(p) or "No telemetry for this category"),
                      "gotchas": gotchas(cat, p, list(dict.fromkeys(nb + ns)), v["strict"])}
    return {"id": rid, "title": title, "technique_ids": techniques, "category": cat, "category_label": d.CATEGORIES.get(cat, cat),
            "fp_notes": fp, "broad_summary": summary(v["broad"]), "strict_summary": summary(v["strict"]), "same": v["same"],
            "queries": queries}


def from_record(rec: dict, platforms: list[str] | None = None, days: int = 30) -> list[dict]:
    """Detections for a research record's detection opportunities that carry a neutral spec."""
    out = []
    for o in rec.get("detection_opportunities", []) or []:
        spec = o.get("spec")
        if not isinstance(spec, dict) or not spec.get("conditions"):
            continue
        out.append({**build({"id": o.get("id"), "title": o.get("title"), "spec": spec, "techniques": o.get("techniques"),
                             "fp_notes": o.get("fp_notes")}, platforms, days),
                    "behaviour_ref": o.get("behaviour_ref"), "logic": o.get("logic")})
    return out
