"""IoC lifecycle: confidence (0-100), TTL decay, expiry and suppression.

TTL per type (osint.EXPIRY_DEFAULTS, editable in Settings > OSINT): IPs 14 days, domains / URLs 60 days, file hashes
365 days, counted from the indicator's intel first-seen (earliest vendor publication; the record's sources or creation
date when unknown).

State:
  active      usable in exports and IoC hunts
  expired     past its TTL (or the analyst/pipeline verdict says expired): kept in the record for history, left out of
              active exports and IoC retro-hunts. Behavioural (IoA / TTP) hunts never expire.
  suppressed  shared infrastructure where an IoC is meaningless or harmful to block: CDN edges, public DNS resolvers,
              allow-listed domains, benign / known-good verdicts, analyst exclusions.

Confidence: verdict, vendor role, corroborating sources, best source reliability and OSINT reputation, decayed linearly
to half by the end of the TTL. Computed at read time, so existing records get it without a re-run.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone

from . import osint
from .ioc import _in_allow_list

# Shared CDN edges and public resolvers: one IP serves thousands of unrelated sites.
CDN_RANGES: dict[str, list[str]] = {
    "Cloudflare edge": ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
                        "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
                        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2606:4700::/32"],
    "Fastly edge": ["151.101.0.0/16", "199.232.0.0/16", "146.75.0.0/17", "2a04:4e40::/32"],
    "Akamai edge": ["23.32.0.0/11", "23.192.0.0/11", "2.16.0.0/13", "104.64.0.0/10", "184.24.0.0/13"],
    "Amazon CloudFront edge": ["13.32.0.0/15", "13.224.0.0/14", "52.84.0.0/15", "54.230.0.0/16", "54.239.128.0/18", "99.84.0.0/16", "205.251.192.0/19"],
}
RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
             "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111"}
_NETS = [(name, ipaddress.ip_network(n)) for name, nets in CDN_RANGES.items() for n in nets]

REL_POINTS = {"A": 10, "B": 6, "C": 3}
VERDICT_POINTS = {"malicious": 35, "suspicious": 15, "unknown": 0}


def _refang(v: str) -> str:
    return (v or "").replace("[.]", ".").replace("(.)", ".").replace("hxxp", "http")


def suppression(t: str, value: str) -> dict | None:
    v = _refang(value).strip()
    if t in ("ipv4", "ipv6"):
        if v in RESOLVERS:
            return {"reason": "cloud_range", "detail": "Public DNS resolver"}
        try:
            addr = ipaddress.ip_address(v)
        except ValueError:
            return None
        for name, net in _NETS:
            if addr.version == net.version and addr in net:
                return {"reason": "cdn", "detail": f"{name} ({net}): shared by many unrelated sites"}
    if t == "domain" and _in_allow_list(v):
        return {"reason": "allow_list", "detail": "Allow-listed vendor or platform domain"}
    return None


def _dt(v) -> datetime | None:
    if not v:
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        try:
            d = datetime.strptime(str(v)[:10], "%Y-%m-%d")
        except ValueError:
            return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def annotate(rec: dict, expiry: dict | None = None, now: datetime | None = None, created: datetime | None = None) -> dict:
    """Set confidence, ttl_days, expires_at, state and suppression on every record["iocs"] entry. Mutates and returns rec."""
    now = now or datetime.now(timezone.utc)
    expiry = expiry or osint.EXPIRY_DEFAULTS
    srcs = {s.get("id"): s for s in rec.get("sources", []) or []}
    for i in rec.get("iocs", []) or []:
        t = i.get("type", "")
        ttl = expiry.get(t)
        fs = _dt(i.get("intel_first_seen"))
        if fs is None:
            dates = [_dt(srcs.get(sid, {}).get("published")) for sid in i.get("source_ids", [])]
            dates = [d for d in dates if d]
            fs = min(dates) if dates else _dt(created)
        exp = _dt(i.get("expires_at")) or (fs + timedelta(days=ttl) if (fs and ttl) else None)
        sup = suppression(t, i.get("value", ""))
        verdict = i.get("verdict") or "unknown"
        if verdict == "benign" or i.get("known_good"):
            sup = sup or {"reason": "allow_list", "detail": i.get("known_good") or "Benign verdict"}
        if i.get("excluded"):
            sup = sup or {"reason": "analyst", "detail": "Excluded by an analyst"}
        expired = verdict == "expired" or bool(exp and now >= exp)
        # Confidence
        score = 20 + VERDICT_POINTS.get(verdict if verdict != "expired" else i.get("pipeline_verdict", "unknown"), 0)
        if i.get("role"):
            score += 10
        score += min(24, 8 * len(i.get("source_ids", []) or []))
        score += max([REL_POINTS.get(srcs.get(sid, {}).get("reliability", "C"), 3) for sid in i.get("source_ids", []) or []] or [0])
        if "malicious" in (i.get("reputation_summary") or "").lower():
            score += 10
        if exp and ttl and not expired:
            left = max(0.0, min(1.0, (exp - now).total_seconds() / (ttl * 86400)))
            score = score * (0.5 + 0.5 * left)
        if sup:
            score = min(score, 10)
        if expired:
            score = min(score, 25)
        i["confidence"] = int(max(0, min(100, round(score))))
        i["ttl_days"] = ttl
        i["valid_until"] = exp.isoformat() if exp else None  # computed; the stored expires_at is left as the pipeline set it
        i["state"] = "suppressed" if sup else "expired" if expired else "active"
        if sup:
            i["suppression"] = sup
        else:
            i.pop("suppression", None)
    from .corroboration import annotate as corroborate

    return corroborate(rec)  # single-source D4 indicators become "quarantined"


COMPUTED_KEYS = ("confidence", "ttl_days", "valid_until", "state", "suppression")


def strip(rec: dict) -> dict:
    """Remove read-time lifecycle fields before a record is saved (they are recomputed on every read)."""
    from .corroboration import strip as strip_corroboration

    for i in rec.get("iocs", []) or []:
        for k in COMPUTED_KEYS:
            i.pop(k, None)
    return strip_corroboration(rec)


def active(rec: dict) -> list[dict]:
    return [i for i in rec.get("iocs", []) or [] if i.get("state", "active") == "active"]
