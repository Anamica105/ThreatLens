"use client";

import { ArrowDownCircle, ArrowUpCircle, FlaskConical, Plus, RefreshCw, Trash2 } from "lucide-react";
import { useState } from "react";
import { useApp } from "@/components/providers";
import { Badge, Pill } from "@/components/ui/badges";
import { Button } from "@/components/ui/button";
import { ErrorState, SkeletonRows, useToast } from "@/components/ui/feedback";
import { Field, Input, Select, Toggle } from "@/components/ui/forms";
import { Page, PageHeader } from "@/components/ui/layout";
import { Dialog } from "@/components/ui/overlay";
import { ReliabilityBadge } from "@/components/ui/reliability";
import { api, post, put } from "@/lib/api";
import { FEED_HEALTH } from "@/lib/digest";
import { relative, utc } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import { CODE_META, TIER_LABEL, type FeedSource, type SourceReliabilityTier } from "@/lib/sources";

type Payload = { feeds: FeedSource[] };
type TestResult = { ok: boolean; count: number; entries: { title: string; link: string }[]; error: string | null; error_kind: string | null };

const TIER_HELP: Record<SourceReliabilityTier, string> = {
  tier1_verified: "Only these sources can trigger overnight auto-research and standalone Digest alerts.",
  tier2_discovered: "Used for discovery during research and CVE / zero-day lookups. Promote a feed after review to make it Tier 1.",
};

/** Settings → Sources: the feed registry. Leads and admins add, test, toggle and promote feeds without code changes. */
export default function SourcesSettings() {
  const { user } = useApp();
  const toast = useToast();
  const canAdmin = user?.role === "lead" || user?.role === "admin";
  const { data, error, reload } = useApi<Payload>("/api/sources/feeds", { interval: 30000 });
  const [adding, setAdding] = useState(false);
  const [testing, setTesting] = useState<string | null>(null);
  const [result, setResult] = useState<{ feed: FeedSource; r: TestResult } | null>(null);
  const [checking, setChecking] = useState(false);

  const act = async (fn: () => Promise<unknown>, ok?: string) => {
    try { await fn(); await reload(); if (ok) toast({ tone: "success", message: ok }); }
    catch (e) { toast({ tone: "danger", message: (e as Error).message }); }
  };
  const test = async (f: FeedSource) => {
    setTesting(f.id);
    try { setResult({ feed: f, r: await post<TestResult>(`/api/sources/feeds/${f.id}/test`) }); await reload(); }
    catch (e) { toast({ tone: "danger", message: (e as Error).message }); }
    finally { setTesting(null); }
  };
  const checkAll = async () => {
    setChecking(true);
    await act(() => post("/api/digest/refresh"), "Checking every enabled feed in the background (up to a minute with retries).");
    setTimeout(() => { reload(); setChecking(false); }, 25000);
  };

  const feeds = data?.feeds ?? [];
  const tiers: SourceReliabilityTier[] = ["tier1_verified", "tier2_discovered"];

  return (
    <Page>
      <PageHeader crumbs={[{ label: "Settings", href: "/settings" }, { label: "Sources" }]} title="Sources"
        description="Feed registry with NATO reliability codes. Feeds are fetched with rotating user agents, conditional requests, retries and fallback URLs; the SSRF guard is never relaxed."
        actions={canAdmin && <div className="flex gap-2">
          <Button size="sm" icon={<RefreshCw className={checking ? "animate-spin" : undefined} />} onClick={checkAll} disabled={checking}>Check all feeds</Button>
          <Button size="sm" variant="primary" icon={<Plus />} onClick={() => setAdding(true)}>Add feed</Button>
        </div>}>
        <div className="mt-3 flex flex-wrap gap-2">
          {(["A1", "A2", "B2", "C3", "D4"] as const).map((c) => <span key={c} title={CODE_META[c].help}><ReliabilityBadge code={c} /></span>)}
        </div>
      </PageHeader>
      {error && !data ? <ErrorState error={error} onRetry={reload} /> : !data ? <SkeletonRows rows={8} /> : (
        <div className="space-y-6">
          {tiers.map((tier) => {
            const rows = feeds.filter((f) => f.tier === tier);
            return (
              <section key={tier}>
                <h2 className="text-h3 font-semibold">{TIER_LABEL[tier]} <span className="text-fg-muted">({rows.length})</span></h2>
                <p className="mb-2 text-body-sm text-fg-muted">{TIER_HELP[tier]}</p>
                {rows.length === 0 ? <p className="rounded-md border border-dashed border-line p-4 text-body-sm text-fg-muted">No feeds in this tier yet.</p> : (
                  <div className="overflow-x-auto rounded-md border border-line bg-surface">
                    <table className="tl-table w-full">
                      <thead><tr><th>Feed</th><th>Reliability</th><th>Health</th><th>Last sync</th><th className="num">Items</th><th>Enabled</th>{canAdmin && <th aria-label="Actions" />}</tr></thead>
                      <tbody>
                        {rows.map((f) => {
                          const h = f.health;
                          return (
                            <tr key={f.id} className={f.enabled ? undefined : "opacity-60"}>
                              <td className="max-w-[320px]">
                                <div className="flex flex-wrap items-center gap-1.5 font-semibold">{f.name}
                                  {f.kind === "kev_json" && <Badge tone="danger">KEV JSON</Badge>}
                                  {!f.builtin && <Badge tone="muted">Added</Badge>}
                                  {f.can_trigger_autorun && <Badge tone="accent" title="Can trigger overnight auto-research and Digest alerts">Auto-run</Badge>}
                                </div>
                                <div className="truncate font-mono text-mono-sm text-fg-muted" title={h?.url_used ?? f.url}>{h?.url_used ?? f.url}</div>
                                {f.promoted_by && <div className="text-caption text-fg-muted">Promoted by {f.promoted_by}{f.promoted_at && ` ${relative(f.promoted_at)}`}</div>}
                              </td>
                              <td><ReliabilityBadge code={f.code} /></td>
                              <td>{h ? <Pill tone={FEED_HEALTH[h.status]?.tone ?? "muted"}>{FEED_HEALTH[h.status]?.label ?? h.status}</Pill> : <span className="text-fg-muted">—</span>}
                                {h?.error && <div className="max-w-[240px] truncate text-caption text-danger" title={h.error}>{h.error_kind}: {h.error}</div>}</td>
                              <td className="whitespace-nowrap">{h?.last_success ? <span title={utc(h.last_success)}>{relative(h.last_success)}</span> : <span className="text-fg-muted">Never</span>}</td>
                              <td className="num">{h?.entries ?? "—"}</td>
                              <td><Toggle checked={f.enabled} disabled={!canAdmin} label={<span className="sr-only">Enable {f.name}</span>}
                                onChange={(v) => act(() => put(`/api/sources/feeds/${f.id}`, { enabled: v }), `${f.name} ${v ? "enabled" : "disabled"}`)} /></td>
                              {canAdmin && (
                                <td className="whitespace-nowrap text-right">
                                  <div className="flex justify-end gap-1">
                                    <Button size="sm" icon={<FlaskConical />} loading={testing === f.id} onClick={() => test(f)}>Test</Button>
                                    {tier === "tier2_discovered"
                                      ? <Button size="sm" icon={<ArrowUpCircle />} onClick={() => act(() => post(`/api/sources/feeds/${f.id}/promote`), `${f.name} promoted to Tier 1`)}>Promote</Button>
                                      : !f.builtin && <Button size="sm" icon={<ArrowDownCircle />} onClick={() => act(() => post(`/api/sources/feeds/${f.id}/promote?tier1=false`), `${f.name} moved to Tier 2`)}>Demote</Button>}
                                    {!f.builtin && <Button size="sm" variant="danger-secondary" icon={<Trash2 />} aria-label={`Delete ${f.name}`}
                                      onClick={() => confirm(`Delete the feed "${f.name}"?`) && act(() => api(`/api/sources/feeds/${f.id}`, { method: "DELETE" }), "Feed deleted")} />}
                                  </div>
                                </td>
                              )}
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            );
          })}
        </div>
      )}
      <AddFeed open={adding} onClose={() => setAdding(false)} onAdded={async () => { setAdding(false); await reload(); toast({ tone: "success", message: "Feed added to Tier 2. Test it, then promote it after review." }); }} />
      <Dialog open={!!result} onClose={() => setResult(null)} title={result ? `Test: ${result.feed.name}` : ""}
        description={result?.r.ok ? `${result.r.count} entries fetched` : "The feed could not be fetched"}>
        {result && (result.r.ok ? (
          <ul className="space-y-1 text-body-sm">{result.r.entries.map((e) => <li key={e.link} className="truncate">· {e.title || e.link}</li>)}</ul>
        ) : <p className="text-body-sm text-danger"><span className="font-mono">{result.r.error_kind}</span> {result.r.error}</p>)}
      </Dialog>
    </Page>
  );
}

function AddFeed({ open, onClose, onAdded }: { open: boolean; onClose: () => void; onAdded: () => void }) {
  const toast = useToast();
  const [f, setF] = useState({ name: "", url: "", kind: "rss", code: "C3", fallback: "" });
  const [busy, setBusy] = useState(false);
  const save = async () => {
    setBusy(true);
    try {
      await post("/api/sources/feeds", { name: f.name, url: f.url, kind: f.kind, code: f.code, fallback_urls: f.fallback.split(/\s+/).filter(Boolean) });
      setF({ name: "", url: "", kind: "rss", code: "C3", fallback: "" });
      onAdded();
    } catch (e) { toast({ tone: "danger", message: (e as Error).message }); }
    finally { setBusy(false); }
  };
  return (
    <Dialog open={open} onClose={onClose} title="Add feed" description="New feeds join Tier 2. Promote them to Tier 1 once you have reviewed their output."
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={f.name.length < 2 || !/^https?:\/\//.test(f.url)} onClick={save}>Add feed</Button></>}>
      <div className="space-y-3">
        <Field label="Name"><Input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} placeholder="Example Research Blog" /></Field>
        <Field label="Feed URL" help="RSS / Atom, or a KEV-style JSON feed. Must be a public http(s) address."><Input value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} placeholder="https://research.example.com/feed.xml" /></Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Format"><Select value={f.kind} onChange={(v) => setF({ ...f, kind: v })} options={[{ value: "rss", label: "RSS / Atom" }, { value: "kev_json", label: "KEV JSON" }]} /></Field>
          <Field label="Starting reliability"><Select value={f.code} onChange={(v) => setF({ ...f, code: v })}
            options={(["C3", "D4"] as const).map((c) => ({ value: c, label: `${c} · ${CODE_META[c].label}` }))} /></Field>
        </div>
        <Field label="Fallback URLs" optional help="Space-separated, tried in order when the main URL fails."><Input value={f.fallback} onChange={(e) => setF({ ...f, fallback: e.target.value })} /></Field>
      </div>
    </Dialog>
  );
}
