"use client";

import { Plus, Radar, Trash2 } from "lucide-react";
import { useParams, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { useApp } from "@/components/providers";
import { Button, ButtonLink, IconButton } from "@/components/ui/button";
import { Alert, ErrorState, SkeletonRows, useToast } from "@/components/ui/feedback";
import { ChipInput, Field, Input, Select, Toggle } from "@/components/ui/forms";
import { Page, PageHeader, Panel } from "@/components/ui/layout";
import { api, put } from "@/lib/api";
import type { ClientEnvironment } from "@/lib/client-assets";
import { DIALECT_LABEL, SECTOR_LABEL } from "@/lib/sectors";
import type { Workspace } from "@/lib/types";
import { Badge } from "@/components/ui/badges";
import { useApi } from "@/lib/hooks";

type Catalog = { technologies: { tag: string; label: string }[]; log_categories: { id: string; label: string }[] };
type Tech = ClientEnvironment["tech_stack"][number] & { assetsText: string };
type Log = ClientEnvironment["log_sources"][number] & { fieldsText: string };

const PLATFORMS = ["splunk", "sentinel", "defender", "crowdstrike", "elastic", "qradar", "chronicle", "other"].map((p) => ({ value: p, label: p === "defender" ? "Defender XDR" : p.charAt(0).toUpperCase() + p.slice(1) }));
const STATUSES = [{ value: "active", label: "Active" }, { value: "degraded", label: "Degraded" }, { value: "planned", label: "Planned" }];
const split = (s: string) => s.split(/[,\n]+/).map((x) => x.trim()).filter(Boolean);
/** Assets are separated by commas, semicolons or new lines, but a comma inside a number ("~1,900 workstations") is kept. */
const splitAssets = (s: string) => s.split(/\s*(?:,(?!\d{3}\b)|;|\n)\s*/).map((x) => x.trim()).filter(Boolean);

const domainErr = (v: string) => (/^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}\.?$/i.test(v) ? null : "Not a domain");
const hostErr = (v: string) => (/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.?$/i.test(v) ? null : "Not a hostname");
const rangeErr = (v: string) => (/^\d{1,3}(\.\d{1,3}){3}(\/([0-9]|[12][0-9]|3[0-2]))?$/.test(v) || /^[0-9a-f:]+(\/\d{1,3})?$/i.test(v) ? null : "Not an IP or CIDR range");

/** Settings → Clients → <client>: domains/hosts, technology stack and log sources with SIEM index mappings. */
export default function ClientInventory() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const toast = useToast();
  const { user, workspaces, reloadWorkspaces } = useApp();
  const canEdit = user?.role === "lead" || user?.role === "admin";
  const ws = workspaces.find((w) => w.id === id);
  const { data: env, error, reload } = useApi<ClientEnvironment>(`/api/workspaces/${id}/environment`);
  const { data: catalog } = useApi<Catalog>("/api/radar/catalog");

  const [complete, setComplete] = useState(false);
  const [domains, setDomains] = useState<string[]>([]);
  const [hostnames, setHostnames] = useState<string[]>([]);
  const [ranges, setRanges] = useState<string[]>([]);
  const [tech, setTech] = useState<Tech[]>([]);
  const [logs, setLogs] = useState<Log[]>([]);
  const [saving, setSaving] = useState(false);
  const [dirty, setDirty] = useState(false);

  useEffect(() => {
    if (!env) return;
    setComplete(env.inventory_complete);
    setDomains(env.domains);
    setHostnames(env.hostnames);
    setRanges(env.ip_ranges);
    setTech(env.tech_stack.map((t) => ({ ...t, assetsText: t.assets.join("; ") })));
    // Seeded rows may omit optional keys.
    setLogs(env.log_sources.map((l) => ({
      category: l.category, platform: l.platform ?? "splunk", sourcetype: l.sourcetype ?? "", index: l.index ?? "", table: l.table ?? "",
      filter: l.filter ?? "", fields: l.fields ?? [], status: l.status ?? "active", fieldsText: (l.fields ?? []).join(", "),
    })));
    setDirty(false);
  }, [env]);

  const touch = <T,>(set: (v: T) => void) => (v: T) => { set(v); setDirty(true); };
  const patchTech = (i: number, p: Partial<Tech>) => { setTech(tech.map((t, j) => (j === i ? { ...t, ...p } : t))); setDirty(true); };
  const patchLog = (i: number, p: Partial<Log>) => { setLogs(logs.map((l, j) => (j === i ? { ...l, ...p } : l))); setDirty(true); };
  const techLabel = (tag: string) => catalog?.technologies.find((t) => t.tag === tag)?.label;

  const clearInventory = async () => {
    if (!window.confirm(`Remove the inventory for ${ws?.name ?? id}? Domains, hostnames, tech stack and log sources are deleted; the client becomes sector-only.`)) return;
    try {
      await api(`/api/workspaces/${id}/environment`, { method: "DELETE" });
      await Promise.all([reload(), reloadWorkspaces()]);
      toast({ tone: "success", message: "Inventory removed. Threat Radar now uses the sector profile only." });
    } catch (e) { toast({ tone: "danger", message: (e as Error).message }); }
  };

  const save = async () => {
    setSaving(true);
    try {
      await put(`/api/workspaces/${id}/environment`, {
        inventory_complete: complete, domains, hostnames, ip_ranges: ranges,
        tech_stack: tech.filter((t) => t.tag.trim()).map((t) => ({ tag: t.tag, name: t.name, version: t.version, assets: splitAssets(t.assetsText) })),
        log_sources: logs.filter((l) => l.category.trim()).map((l) => ({
          category: l.category, platform: l.platform, sourcetype: l.sourcetype, index: l.index, table: l.table, filter: l.filter,
          fields: split(l.fieldsText), status: l.status,
        })),
      });
      await Promise.all([reload(), reloadWorkspaces()]);
      toast({ tone: "success", message: `Saved ${ws?.name ?? id}. Threat Radar now uses this inventory.` });
    } catch (e) {
      toast({ tone: "danger", message: (e as Error).message });
    } finally {
      setSaving(false);
    }
  };

  return (
    <Page>
      <PageHeader crumbs={[{ label: "Settings", href: "/settings" }, { label: "Clients", href: "/settings/clients" }, { label: ws?.name ?? id }]}
        title={<span className="flex items-center gap-2">{ws && <span className="size-3 rounded-[2px]" style={{ background: ws.color }} />}{ws?.name ?? id}</span>}
        description={env?.inventory_updated ? `Sector-first profile · optional inventory last updated ${env.inventory_updated}` : "Sector-first profile · no inventory held (sector-only)"}
        actions={<>
          <ButtonLink href={`/radar?ws=${id}`} icon={<Radar />}>Threat Radar</ButtonLink>
          {canEdit && <Button variant="primary" onClick={save} loading={saving} disabled={!dirty || !env}>Save inventory</Button>}
        </>} />

      {error ? <ErrorState error={error} onRetry={reload} /> : !env ? <SkeletonRows rows={6} /> : (
        <div className="max-w-5xl space-y-4">
          {!canEdit && <Alert tone="info" title="Read only">Only leads and admins can change a client&apos;s inventory.</Alert>}
          {ws && <ProfilePanel key={ws.id} ws={ws} canEdit={canEdit} onSaved={reloadWorkspaces} />}
          <div className="flex flex-wrap items-end justify-between gap-2 pt-2">
            <div>
              <h2 className="text-h3 font-semibold">Optional inventory (advanced)</h2>
              <p className="text-body-sm text-fg-muted">Only if this client agrees to share it. Upgrades Threat Radar from sector relevance to verified exposure and log readiness, and keeps the client&apos;s own hosts out of IoCs.</p>
            </div>
            {canEdit && (env.tech_stack.length > 0 || env.log_sources.length > 0 || env.domains.length > 0) && (
              <Button size="sm" variant="danger" onClick={clearInventory}>Remove inventory (sector-only)</Button>
            )}
          </div>
          <fieldset disabled={!canEdit} className="space-y-4">
            <Panel title="Inventory status">
              <Toggle checked={complete} onChange={touch(setComplete)} label="This inventory is complete" />
              <p className="mt-1 text-caption text-fg-muted">
                When complete, a threat whose technology is not listed shows as <strong>Not applicable</strong>; otherwise it shows as <strong>Unverified</strong>.
              </p>
            </Panel>

            <Panel title="Domains and internal assets">
              <p className="mb-3 text-body-sm text-fg-muted">
                Values here are the client&apos;s own infrastructure. ThreatLens tags them as <strong>target assets</strong> instead of IoCs, so they are never
                sent to OSINT reputation lookups or put into IoC hunts.
              </p>
              <div className="grid gap-4 md:grid-cols-3">
                <Field label="Primary domains" help="Covers every subdomain, e.g. contoso.energy → *.contoso.energy" htmlFor="domains">
                  <ChipInput id="domains" values={domains} onChange={touch(setDomains)} validate={domainErr} placeholder="contoso.energy" />
                </Field>
                <Field label="Asset hostnames" help="Exact hosts, e.g. vc01.contoso.energy. Hostnames listed in the tech stack are included too." htmlFor="hosts">
                  <ChipInput id="hosts" values={hostnames} onChange={touch(setHostnames)} validate={hostErr} placeholder="vc01.contoso.energy" />
                </Field>
                <Field label="IP ranges" help="Public and internal ranges in CIDR, e.g. 203.0.113.32/27" htmlFor="ranges">
                  <ChipInput id="ranges" values={ranges} onChange={touch(setRanges)} validate={rangeErr} placeholder="10.40.0.0/16" />
                </Field>
              </div>
            </Panel>

            <Panel title="Technology stack" actions={canEdit && (
              <Button size="sm" icon={<Plus />} onClick={() => { setTech([...tech, { tag: "", name: "", version: "", assets: [], assetsText: "" }]); setDirty(true); }}>Add technology</Button>
            )}>
              <p className="mb-3 text-body-sm text-fg-muted">Threat Radar matches threats on the <strong>tag</strong>. Pick a known tag or type a custom one (lower-case, hyphenated).</p>
              <datalist id="tech-tags">{catalog?.technologies.map((t) => <option key={t.tag} value={t.tag}>{t.label}</option>)}</datalist>
              {tech.length === 0 && <p className="text-body-sm text-fg-muted">No technology listed.</p>}
              <div className="space-y-2">
                {tech.map((t, i) => (
                  <div key={i} className="grid items-start gap-2 rounded-sm border border-line p-2 md:grid-cols-[180px_1fr_120px_1.4fr_auto]">
                    <Input inputSize="sm" list="tech-tags" aria-label="Tag" placeholder="vmware-vcenter" value={t.tag} className="font-mono"
                      onChange={(e) => patchTech(i, { tag: e.target.value.toLowerCase(), name: t.name || techLabel(e.target.value) || "" })} />
                    <Input inputSize="sm" aria-label="Product name" placeholder={techLabel(t.tag) ?? "Product name"} value={t.name} onChange={(e) => patchTech(i, { name: e.target.value })} />
                    <Input inputSize="sm" aria-label="Version" placeholder="Version" value={t.version} onChange={(e) => patchTech(i, { version: e.target.value })} />
                    <Input inputSize="sm" aria-label="Assets" placeholder="Assets, separated by commas or semicolons" value={t.assetsText} onChange={(e) => patchTech(i, { assetsText: e.target.value })} />
                    {canEdit && <IconButton size="sm" label="Remove technology" onClick={() => { setTech(tech.filter((_, j) => j !== i)); setDirty(true); }}><Trash2 /></IconButton>}
                  </div>
                ))}
              </div>
            </Panel>

            <Panel title="Ingested log sources and SIEM index mappings" actions={canEdit && (
              <Button size="sm" icon={<Plus />} onClick={() => { setLogs([...logs, { category: "", platform: "splunk", sourcetype: "", index: "", table: "", filter: "", fields: [], status: "active", fieldsText: "" }]); setDirty(true); }}>Add log source</Button>
            )}>
              <p className="mb-3 text-body-sm text-fg-muted">
                Each row maps a normalized category to where the client&apos;s data actually lands, e.g. <span className="font-mono">ms:iis:auto → index=contoso_iis</span>.
                Hunt readiness counts only <strong>Active</strong> sources; queries are rendered against the index or table here.
              </p>
              <datalist id="log-cats">{catalog?.log_categories.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}</datalist>
              {logs.length === 0 && <p className="text-body-sm text-fg-muted">No log sources listed.</p>}
              <div className="space-y-2">
                {logs.map((l, i) => (
                  <div key={i} className="rounded-sm border border-line p-2">
                    <div className="grid gap-2 md:grid-cols-[170px_140px_1fr_1fr_110px_auto]">
                      <Input inputSize="sm" list="log-cats" aria-label="Category" placeholder="web_access" value={l.category} className="font-mono"
                        onChange={(e) => patchLog(i, { category: e.target.value.toLowerCase() })} />
                      <Select size="sm" ariaLabel="Platform" value={l.platform} onChange={(v) => patchLog(i, { platform: v })} options={PLATFORMS} />
                      <Input inputSize="sm" aria-label="Sourcetype" placeholder="Sourcetype, e.g. ms:iis:auto" value={l.sourcetype} className="font-mono" onChange={(e) => patchLog(i, { sourcetype: e.target.value })} />
                      {l.platform === "splunk" || l.platform === "qradar" || l.platform === "elastic" ? (
                        <Input inputSize="sm" aria-label="Index" placeholder="Index, e.g. contoso_iis" value={l.index} className="font-mono" onChange={(e) => patchLog(i, { index: e.target.value })} />
                      ) : (
                        <Input inputSize="sm" aria-label="Table" placeholder="Table, e.g. DeviceNetworkEvents" value={l.table} className="font-mono" onChange={(e) => patchLog(i, { table: e.target.value })} />
                      )}
                      <Select size="sm" ariaLabel="Status" value={l.status} onChange={(v) => patchLog(i, { status: v as Log["status"] })} options={STATUSES} />
                      {canEdit && <IconButton size="sm" label="Remove log source" onClick={() => { setLogs(logs.filter((_, j) => j !== i)); setDirty(true); }}><Trash2 /></IconButton>}
                    </div>
                    <div className="mt-2 grid gap-2 md:grid-cols-2">
                      <Input inputSize="sm" aria-label="Filter" placeholder="Extra filter, e.g. EventCode=3" value={l.filter} className="font-mono" onChange={(e) => patchLog(i, { filter: e.target.value })} />
                      <Input inputSize="sm" aria-label="Extracted fields" placeholder="Extracted fields, comma separated (CIM names)" value={l.fieldsText} className="font-mono" onChange={(e) => patchLog(i, { fieldsText: e.target.value })} />
                    </div>
                  </div>
                ))}
              </div>
            </Panel>
          </fieldset>
          {canEdit && (
            <div className="flex justify-end gap-2">
              <Button onClick={() => router.push("/settings/clients")}>Back to clients</Button>
              <Button variant="primary" onClick={save} loading={saving} disabled={!dirty}>Save inventory</Button>
            </div>
          )}
        </div>
      )}
    </Page>
  );
}


/** Sector-first profile: sector, region, query dialect. The telemetry connector is reserved for a later phase. */
function ProfilePanel({ ws, canEdit, onSaved }: { ws: Workspace; canEdit: boolean; onSaved: () => Promise<void> | void }) {
  const toast = useToast();
  const [sector, setSector] = useState<string>(ws.sector ?? "");
  const [region, setRegion] = useState(ws.region ?? "");
  const [dialect, setDialect] = useState<string>(ws.dialect ?? "sigma");
  const [saving, setSaving] = useState(false);
  const dirty = sector !== (ws.sector ?? "") || region !== (ws.region ?? "") || dialect !== (ws.dialect ?? "sigma");
  const save = async () => {
    setSaving(true);
    try {
      await put(`/api/workspaces/${ws.id}/profile`, { sector, region, dialect });
      await onSaved();
      toast({ tone: "success", message: "Profile saved. Sector relevance updates on Threat Radar immediately." });
    } catch (e) { toast({ tone: "danger", message: (e as Error).message }); } finally { setSaving(false); }
  };
  return (
    <Panel title="Client profile" actions={canEdit && <Button size="sm" variant="primary" onClick={save} loading={saving} disabled={!dirty || !sector}>Save profile</Button>}>
      <fieldset disabled={!canEdit} className="grid gap-4 md:grid-cols-4">
        <Field label="Industry sector" htmlFor="p-sector">
          <Select id="p-sector" value={sector} onChange={setSector}
            options={[{ value: "", label: "Select…" }, ...Object.entries(SECTOR_LABEL).map(([value, label]) => ({ value, label }))]} />
        </Field>
        <Field label="Region" htmlFor="p-region"><Input id="p-region" value={region} onChange={(e) => setRegion(e.target.value)} placeholder="EU, North America…" /></Field>
        <Field label="SIEM query dialect" htmlFor="p-dialect">
          <Select id="p-dialect" value={dialect} onChange={setDialect} options={Object.entries(DIALECT_LABEL).map(([value, label]) => ({ value, label }))} />
        </Field>
        <Field label="Telemetry connector" help="Live client log ingestion is planned; ThreatLens reads no client telemetry today.">
          <div className="flex h-9 items-center"><Badge tone="muted">Not connected</Badge></div>
        </Field>
      </fieldset>
    </Panel>
  );
}
