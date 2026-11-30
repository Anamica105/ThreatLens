/**
 * Client-owned assets (GET /api/client-assets; mirrors api/app/client_assets.py). A domain, hostname or IP that belongs
 * to a client is a *target asset*, never an IoC: it is shown as context and kept out of IoC chips, hunts and lookups.
 */

export interface ClientAssetList {
  clients: { workspace_id: string; name: string; domains: string[]; hostnames: string[]; ip_ranges: string[] }[];
}

export interface AssetMatch { workspace_id: string; workspace_name: string; matched: string; kind: "domain" | "hostname" | "ip_range" }

/** Client inventory stored on the workspace (Workspace.environment), edited in Settings → Clients. */
export interface ClientEnvironment {
  inventory_complete: boolean;
  inventory_updated: string | null;
  domains: string[];
  hostnames: string[];
  ip_ranges: string[];
  tech_stack: { tag: string; name: string; version: string; assets: string[] }[];
  log_sources: {
    category: string; platform: string; sourcetype: string; index: string; table: string; filter: string;
    fields: string[]; status: "active" | "degraded" | "planned";
  }[];
}

const norm = (v: string) => v.trim().toLowerCase().replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/^\*\./, "").replace(/\.$/, "");

function ipv4ToInt(ip: string): number | null {
  const p = ip.split(".");
  if (p.length !== 4 || p.some((x) => !/^\d{1,3}$/.test(x) || +x > 255)) return null;
  return p.reduce((a, x) => a * 256 + +x, 0);
}

function inCidr(ip: string, cidr: string): boolean {
  const [base, bits = "32"] = cidr.split("/");
  const a = ipv4ToInt(ip), b = ipv4ToInt(base), n = +bits;
  if (a === null || b === null || !(n >= 0 && n <= 32)) return false;
  const size = 2 ** (32 - n);
  return Math.floor(a / size) === Math.floor(b / size);
}

export function matchClientAsset(list: ClientAssetList | undefined, type: "domain" | "ip" | "url", value: string): AssetMatch | null {
  if (!list?.clients.length) return null;
  let v = norm(value);
  if (type === "url") v = norm(v.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split(/[/?#]/)[0].split("@").pop()!.split(":")[0]);
  const isIp = ipv4ToInt(v) !== null;
  for (const c of list.clients) {
    if (isIp) {
      const r = c.ip_ranges.find((x) => inCidr(v, x));
      if (r) return { workspace_id: c.workspace_id, workspace_name: c.name, matched: r, kind: "ip_range" };
      continue;
    }
    if (c.hostnames.includes(v)) return { workspace_id: c.workspace_id, workspace_name: c.name, matched: v, kind: "hostname" };
    const d = c.domains.find((x) => v === x || v.endsWith("." + x));
    if (d) return { workspace_id: c.workspace_id, workspace_name: c.name, matched: `*.${d}`, kind: "domain" };
  }
  return null;
}
