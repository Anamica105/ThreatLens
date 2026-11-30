"""Sanitize Attack Lab walkthroughs (curated and generated) before they are shown or saved.

Walkthroughs teach what an attack LOOKS like in telemetry; they must never be usable to reproduce it:
  * IPs outside documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and private ranges are rewritten into
    203.0.113.0/24 (deterministically, so the same IP maps to the same replacement inside an entry),
  * live-looking hostnames are defanged (evil.com -> evil[.]com); *.example and [.]-defanged hosts pass, as do
    well-known system names used in log lines,
  * http(s) URLs are defanged to hxxp(s),
  * long base64 runs are truncated,
  * exploit / loader constructs are redacted: JNDI lookups, eval/assert/system/exec web shells, IEX download cradles.

`check()` returns the problems that remain; generation fails the entry instead of saving it half-clean.
Only the teaching surfaces are touched: stage visuals, telemetry and hunt hints. Hunt queries (detections) and
reference links are left alone.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re

DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8",
                                              "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
_IP = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?![\w.])")
_HOST = re.compile(r"(?<![\w.@\[\\-])((?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|me|app|dev|cloud|online|site|shop|live|tk|pw|cc))(?![\w\[])", re.I)
_URL = re.compile(r"\bhttps?://([^\s/:\"'<>]+)", re.I)
_B64 = re.compile(r"([A-Za-z0-9+/]{48,}={0,2})")
REDACTIONS = [
    (re.compile(r"\$\{jndi:[^}\s]*\}?", re.I), "<JNDI lookup redacted>"),
    (re.compile(r"\b(eval|assert|system|exec|passthru|shell_exec)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)[^)]*\)", re.I), "<web shell redacted>"),
    (re.compile(r"\b(IEX|Invoke-Expression)\s*\(\s*(New-Object|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)[^)]*\)?", re.I), "<download cradle redacted>"),
]
SAFE_HOSTS = {"python-requests", "explorer.exe"}
_SURFACES = ("visual", "telemetry", "hunt_hints")


def _ok_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True  # not an IP (e.g. a version string)
    return any(a in n for n in DOC_NETS)


def _doc_ip(ip: str) -> str:
    return f"203.0.113.{int(hashlib.sha1(ip.encode()).hexdigest(), 16) % 250 + 2}"


def clean_text(s: str) -> str:
    for rx, rep in REDACTIONS:
        s = rx.sub(rep, s)
    # Reserved *.example hosts keep their scheme (browser mockups); anything else is defanged.
    s = _URL.sub(lambda m: m.group(0) if m.group(1).lower().endswith(".example") else re.sub("^http", "hxxp", m.group(0), flags=re.I), s)
    s = _IP.sub(lambda m: m.group(1) if _ok_ip(m.group(1)) else _doc_ip(m.group(1)), s)

    def host(m):
        h = m.group(1)
        if h.lower().endswith(".example") or h.lower() in SAFE_HOSTS:
            return h
        head, _, tld = h.rpartition(".")
        return f"{head}[.]{tld}"

    s = _HOST.sub(host, s)
    s = _B64.sub(lambda m: m.group(1)[:24] + "…[truncated]", s)
    return s


def _walk(obj, fn):
    if isinstance(obj, str):
        return fn(obj)
    if isinstance(obj, list):
        return [_walk(x, fn) for x in obj]
    if isinstance(obj, dict):
        return {k: _walk(v, fn) for k, v in obj.items()}
    return obj


def sanitize(entry: dict) -> dict:
    for st in entry.get("stages", []):
        for k in _SURFACES:
            if k in st:
                st[k] = _walk(st[k], clean_text)
    return entry


def _texts(entry: dict) -> list[str]:
    out = []
    for st in entry.get("stages", []):
        for k in _SURFACES:
            _walk(st.get(k), lambda s: out.append(s) or s)
    return out


def check(entry: dict) -> list[str]:
    """Problems left after sanitizing (empty = safe to show)."""
    problems = []
    for s in _texts(entry):
        for ip in _IP.findall(s):
            if not _ok_ip(ip):
                problems.append(f"Non-documentation IP {ip}")
        for m in _HOST.finditer(s):
            if not m.group(1).lower().endswith(".example") and m.group(1).lower() not in SAFE_HOSTS:
                problems.append(f"Live-looking host {m.group(1)}")
        for m in _URL.finditer(s):
            if not m.group(1).lower().endswith(".example"):
                problems.append(f"Live URL {m.group(0)}")
        for rx, _ in REDACTIONS:
            if rx.search(s):
                problems.append(f"Unredacted construct: {rx.pattern[:30]}")
        for b in _B64.findall(s):
            problems.append(f"Untruncated base64 ({len(b)} chars)")
    return sorted(set(problems))
