"""Client-owned assets: domains, hostnames and IP ranges from each workspace's inventory (Workspace.environment).

An article or forwarded email often names the client's own systems ("vc01.contoso.energy was patched", "the portal at
micollab-01.acmebank.com"). Those are *target assets*, not indicators of compromise: they must never be enriched against
OSINT providers (that would leak the client's infrastructure to third parties) or hunted as malicious in the SIEM.

`AssetIndex.match(type, value)` says whether an extracted value belongs to a client and which one.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from .ioc import refang
from .models import Workspace

_HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$")
_SHORT_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_domain(v: str) -> str:
    """'*.Contoso.Energy.' -> 'contoso.energy' (a domain entry always covers its subdomains)."""
    return refang(v).strip().lower().removeprefix("*.").rstrip(".")


def valid_domain(v: str) -> bool:
    return bool(_HOST_RE.match(normalize_domain(v)))


def valid_hostname(v: str) -> bool:
    h = normalize_domain(v)
    return bool(_HOST_RE.match(h) or _SHORT_HOST_RE.match(h))


def looks_like_host(v: str) -> bool:
    """Tech-stack asset entries are free text ('~4,200 workstations', 'all endpoints'); only real hostnames count."""
    return " " not in v and not v.startswith("~") and valid_hostname(v)


@dataclass
class ClientAssets:
    workspace_id: str
    name: str
    domains: list[str] = field(default_factory=list)
    hostnames: set[str] = field(default_factory=set)
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(default_factory=list)


@dataclass
class AssetMatch:
    workspace_id: str
    workspace_name: str
    matched: str  # the inventory entry that matched, e.g. "*.contoso.energy", "vc01.contoso.energy", "10.20.0.0/16"
    kind: str  # domain, hostname, ip_range

    def as_dict(self) -> dict:
        return {"workspace_id": self.workspace_id, "workspace_name": self.workspace_name, "matched": self.matched, "kind": self.kind}


def workspace_assets(w: Workspace) -> ClientAssets:
    env = w.environment or {}
    ca = ClientAssets(w.id, w.name)
    ca.domains = sorted({normalize_domain(d) for d in env.get("domains", []) if valid_domain(d)}, key=len, reverse=True)
    hosts = list(env.get("hostnames", []))
    hosts += [a for t in env.get("tech_stack", []) for a in t.get("assets", []) if looks_like_host(a)]
    ca.hostnames = {normalize_domain(h) for h in hosts if valid_hostname(h)}
    for r in env.get("ip_ranges", []):
        try:
            ca.networks.append(ipaddress.ip_network(r.strip(), strict=False))
        except ValueError:
            continue
    return ca


class AssetIndex:
    def __init__(self, clients: list[ClientAssets]):
        self.clients = [c for c in clients if c.domains or c.hostnames or c.networks]

    @classmethod
    def load(cls, db: Session) -> "AssetIndex":
        return cls([workspace_assets(w) for w in db.query(Workspace).all()])

    def __bool__(self) -> bool:
        return bool(self.clients)

    def match_host(self, host: str) -> AssetMatch | None:
        h = normalize_domain(host).split(":")[0]
        if not h:
            return None
        try:
            return self.match_ip(str(ipaddress.ip_address(h)))
        except ValueError:
            pass
        for c in self.clients:
            if h in c.hostnames:
                return AssetMatch(c.workspace_id, c.name, h, "hostname")
            for d in c.domains:
                if h == d or h.endswith("." + d):
                    return AssetMatch(c.workspace_id, c.name, f"*.{d}", "domain")
        return None

    def match_ip(self, ip: str) -> AssetMatch | None:
        try:
            addr = ipaddress.ip_address(ip.strip())
        except ValueError:
            return None
        for c in self.clients:
            for n in c.networks:
                if addr.version == n.version and addr in n:
                    return AssetMatch(c.workspace_id, c.name, str(n), "ip_range")
        return None

    def match(self, ioc_type: str, value: str) -> AssetMatch | None:
        """Client asset an extracted indicator refers to, or None. Hashes, file names etc. never match."""
        if not self.clients:
            return None
        v = refang(value or "").strip()
        if ioc_type in ("ipv4", "ipv6", "ip"):
            return self.match_ip(v)
        if ioc_type in ("domain", "hostname"):
            return self.match_host(v)
        if ioc_type == "url":
            host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v, flags=re.I).split("/")[0].split("?")[0].rsplit("@", 1)[-1]
            return self.match_host(host.strip("[]"))
        if ioc_type == "email":
            return self.match_host(v.rsplit("@", 1)[-1]) if "@" in v else None
        return None

    def as_list(self) -> list[dict]:
        return [{"workspace_id": c.workspace_id, "name": c.name, "domains": c.domains, "hostnames": sorted(c.hostnames),
                 "ip_ranges": [str(n) for n in c.networks]} for c in self.clients]
