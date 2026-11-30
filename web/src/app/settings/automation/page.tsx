"use client";

import { MoonStar, Pencil, Play, Plus, Trash2 } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { useApp } from "@/components/providers";
import { Badge, Pill } from "@/components/ui/badges";
import { Button, IconButton } from "@/components/ui/button";
import { Alert, EmptyState, ErrorState, ProgressBar, SkeletonRows, useToast } from "@/components/ui/feedback";
import { Checkbox, Field, Input, MultiSelect, Select, Toggle } from "@/components/ui/forms";
import { Page, PageHeader, Panel } from "@/components/ui/layout";
import { Dialog } from "@/components/ui/overlay";
import { api, post, put } from "@/lib/api";
import type { AutoRunRule, AutoRunStatus } from "@/lib/digest";
import { relative } from "@/lib/format";
import { useApi } from "@/lib/hooks";

type Draft = Omit<AutoRunRule, "id" | "created_by" | "updated_at">;
const EMPTY: Draft = {
  name: "", enabled: true, conditions: { kev_addition: true, min_cvss: 9, min_sources: 3, client_tech_match: true },
  workspace_ids: [], depth: "quick", schedule_utc: "05:30", max_runs_per_night: 5, max_tokens_per_run: 600_000, daily_token_ceiling: 2_000_000,
};
const fmt = (n: number) => n.toLocaleString("en-US");

function conditionText(c: AutoRunRule["conditions"]): string[] {
  return [
    c.kev_addition && "CISA KEV addition",
    c.min_cvss != null && `CVSS ≥ ${c.min_cvss}`,
    c.min_sources != null && `Corroborated by ≥ ${c.min_sources} sources`,
    c.client_tech_match && "Matches any client tech stack",
  ].filter(Boolean) as string[];
}

/** Settings → Automation: overnight auto-research rules with hard nightly caps. Leads and admins edit; everyone can read. */
export default function AutomationSettings() {
  const { user, workspaces } = useApp();
  const toast = useToast();
  const canAdmin = user?.role === "lead" || user?.role === "admin";
  const { data, error, reload } = useApi<{ rules: AutoRunRule[]; status: AutoRunStatus }>("/api/automation/rules", { interval: 30000 });
  const [editing, setEditing] = useState<{ id: string | null; d: Draft } | null>(null);
  const [saving, setSaving] = useState(false);
  const wsName = (id: string) => workspaces.find((w) => w.id === id)?.name ?? id;

  const save = async () => {
    if (!editing) return;
    setSaving(true);
    try {
      if (editing.id) await put(`/api/automation/rules/${editing.id}`, editing.d);
      else await post("/api/automation/rules", editing.d);
      setEditing(null);
      await reload();
      toast({ tone: "success", message: "Rule saved" });
    } catch (e) {
      toast({ tone: "danger", message: (e as Error).message });
    } finally {
      setSaving(false);
    }
  };
  const toggle = async (r: AutoRunRule, enabled: boolean) => {
    try { await put(`/api/automation/rules/${r.id}`, { ...r, enabled }); await reload(); } catch (e) { toast({ tone: "danger", message: (e as Error).message }); }
  };
  const runNow = async (r: AutoRunRule) => {
    try {
      await post(`/api/automation/rules/${r.id}/run`);
      toast({ tone: "info", message: `Running “${r.name}” now. It counts towards tonight's caps.` });
      setTimeout(reload, 5000);
    } catch (e) { toast({ tone: "danger", message: (e as Error).message }); }
  };
  const remove = async (r: AutoRunRule) => {
    try { await api(`/api/automation/rules/${r.id}`, { method: "DELETE" }); await reload(); } catch (e) { toast({ tone: "danger", message: (e as Error).message }); }
  };

  const d = editing?.d;
  const setD = (p: Partial<Draft>) => editing && setEditing({ ...editing, d: { ...editing.d, ...p } });
  const setC = (p: Partial<Draft["conditions"]>) => d && setD({ conditions: { ...d.conditions, ...p } });

  return (
    <Page>
      <PageHeader crumbs={[{ label: "Settings", href: "/settings" }, { label: "Automation" }]} title="Automation"
        description="Overnight auto-research: rules pick high-priority threats from the Digest and research them before analysts log in."
        actions={canAdmin && <Button variant="primary" icon={<Plus />} onClick={() => setEditing({ id: null, d: { ...EMPTY } })}>New rule</Button>} />
      <div className="max-w-5xl space-y-4">
        <Alert tone="info" title="Human review stays in the loop">
          Auto-researched records are tagged <strong>Auto-Researched Overnight</strong> and placed <strong>In review</strong>. They are never published automatically: only a reviewer can publish.
          Each run uses the normal pipeline with its Time and Tokens budget; the rule&apos;s per-run token cap is enforced and the rule pauses for the night at its token ceiling.
        </Alert>
        {!canAdmin && <Alert tone="info" title="Read only">Only leads and admins can change automation rules.</Alert>}
        {error && !data ? <ErrorState error={error} onRetry={reload} /> : !data ? <SkeletonRows rows={4} /> : data.rules.length === 0 ? (
          <EmptyState icon={<MoonStar />} title="No rules yet" body="Create a rule to research high-priority threats overnight." />
        ) : data.rules.map((r) => {
          const t = data.status.tonight[r.id];
          return (
            <Panel key={r.id} title={<span className="flex items-center gap-2">{r.name}{!r.enabled && <Badge tone="muted">Disabled</Badge>}</span>}
              actions={<>
                {canAdmin && <Toggle checked={r.enabled} onChange={(v) => toggle(r, v)} label={<span className="sr-only">Enabled</span>} />}
                {canAdmin && r.enabled && <Button size="sm" icon={<Play />} onClick={() => runNow(r)} disabled={data.status.running}>Run now</Button>}
                {canAdmin && <IconButton size="sm" label="Edit rule" onClick={() => setEditing({ id: r.id, d: { ...r } })}><Pencil /></IconButton>}
                {canAdmin && <IconButton size="sm" label="Delete rule" onClick={() => remove(r)}><Trash2 /></IconButton>}
              </>}>
              <div className="grid gap-4 md:grid-cols-3">
                <div className="text-body-sm">
                  <div className="mb-1 text-caption font-semibold text-fg-muted">Triggers (any)</div>
                  <div className="flex flex-wrap gap-1">{conditionText(r.conditions).map((x) => <Badge key={x} tone="accent">{x}</Badge>)}</div>
                  <div className="mt-2 text-fg-muted">Daily at <span className="font-mono">{r.schedule_utc}</span> UTC · {r.depth} depth</div>
                  <div className="text-fg-muted">For {r.workspace_ids.length ? r.workspace_ids.map(wsName).join(", ") : "the clients each threat matches"}</div>
                </div>
                <div className="text-body-sm">
                  <div className="mb-1 text-caption font-semibold text-fg-muted">Caps</div>
                  <div>Max {r.max_runs_per_night} auto-runs per night</div>
                  <div>Max {fmt(r.max_tokens_per_run)} tokens per run</div>
                  <div>Pause at {fmt(r.daily_token_ceiling)} tokens per night</div>
                </div>
                <div className="space-y-2 text-body-sm">
                  <div className="text-caption font-semibold text-fg-muted">Tonight</div>
                  <ProgressBar value={t?.runs ?? 0} max={r.max_runs_per_night} label={`Runs ${t?.runs ?? 0} / ${r.max_runs_per_night}`} />
                  <ProgressBar value={t?.tokens ?? 0} max={r.daily_token_ceiling} label={`Tokens ${fmt(t?.tokens ?? 0)} / ${fmt(r.daily_token_ceiling)}`} />
                  {t?.paused && <Pill tone="warning">Paused: {t.paused}</Pill>}
                  {data.status.last_date[r.id] && <div className="text-caption text-fg-muted">Last ran for {data.status.last_date[r.id]}</div>}
                </div>
              </div>
            </Panel>
          );
        })}

        {data && data.status.history.length > 0 && (
          <Panel title="Recent auto-runs">
            <ul className="divide-y divide-[var(--border-subtle)] text-body-sm">
              {data.status.history.slice(0, 15).map((h, i) => (
                <li key={i} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                  <span className="w-24 shrink-0 text-caption text-fg-muted">{relative(h.at)}</span>
                  {h.note ? <span className="flex-1 text-fg-muted">{h.note}</span> : h.paused ? <Pill tone="warning">Paused · {h.paused}</Pill> : <>
                    <Link href={`/research/${h.research_id}`} className="font-mono text-mono-sm text-accent-text hover:underline">{h.research_id}</Link>
                    <span className="min-w-0 flex-1 truncate">{h.cluster}</span>
                    <span className="text-caption text-fg-muted">{(h.reasons ?? []).join(" · ")}</span>
                    <span className="text-caption tabular text-fg-muted">{fmt(h.tokens ?? 0)} tokens</span>
                    <Pill tone={h.ok ? "success" : "danger"}>{h.ok ? "In review" : "Did not complete"}</Pill>
                  </>}
                  <span className="text-caption text-fg-muted">{h.rule_name}</span>
                </li>
              ))}
            </ul>
          </Panel>
        )}
      </div>

      <Dialog open={!!editing} onClose={() => setEditing(null)} title={editing?.id ? "Edit rule" : "New rule"} size="lg"
        footer={<>
          <Button onClick={() => setEditing(null)}>Cancel</Button>
          <Button variant="primary" onClick={save} loading={saving} disabled={!d?.name.trim()}>Save rule</Button>
        </>}>
        {d && (
          <div className="space-y-5">
            <Field label="Name" htmlFor="rule-name"><Input id="rule-name" value={d.name} onChange={(e) => setD({ name: e.target.value })} placeholder="High-priority overnight" /></Field>
            <fieldset className="space-y-2">
              <legend className="mb-1 text-[13px] font-semibold">Trigger when any of these is true</legend>
              <Checkbox checked={d.conditions.kev_addition} onChange={(v) => setC({ kev_addition: v })} label="CISA KEV addition" />
              <div className="flex flex-wrap items-center gap-2">
                <Checkbox checked={d.conditions.min_cvss != null} onChange={(v) => setC({ min_cvss: v ? 9 : null })} label="CVSS at least" />
                <Input inputSize="sm" type="number" min={0} max={10} step={0.1} className="w-20" aria-label="Minimum CVSS" disabled={d.conditions.min_cvss == null}
                  value={d.conditions.min_cvss ?? ""} onChange={(e) => setC({ min_cvss: e.target.value === "" ? null : Number(e.target.value) })} />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Checkbox checked={d.conditions.min_sources != null} onChange={(v) => setC({ min_sources: v ? 3 : null })} label="Corroborated by at least" />
                <Input inputSize="sm" type="number" min={2} max={50} className="w-20" aria-label="Minimum sources" disabled={d.conditions.min_sources == null}
                  value={d.conditions.min_sources ?? ""} onChange={(e) => setC({ min_sources: e.target.value === "" ? null : Number(e.target.value) })} />
                <span className="text-body-sm">independent sources</span>
              </div>
              <Checkbox checked={d.conditions.client_tech_match} onChange={(v) => setC({ client_tech_match: v })} label="Matches any client tech stack"
                description="Uses each client's inventory (Settings → Clients)." />
            </fieldset>
            <div className="grid gap-4 sm:grid-cols-3">
              <Field label="Schedule (UTC)" htmlFor="rule-time"><Input id="rule-time" type="time" value={d.schedule_utc} onChange={(e) => setD({ schedule_utc: e.target.value })} /></Field>
              <Field label="Depth" htmlFor="rule-depth">
                <Select id="rule-depth" value={d.depth} onChange={(v) => setD({ depth: v as Draft["depth"] })}
                  options={[{ value: "quick", label: "Quick (5)" }, { value: "standard", label: "Standard (10)" }, { value: "deep", label: "Deep (15+)" }]} />
              </Field>
              <Field label="Max auto-runs per night" htmlFor="rule-runs">
                <Input id="rule-runs" type="number" min={1} max={20} value={d.max_runs_per_night} onChange={(e) => setD({ max_runs_per_night: Number(e.target.value) })} />
              </Field>
              <Field label="Max tokens per run" htmlFor="rule-tpr" help="Enforced as the run's token budget.">
                <Input id="rule-tpr" type="number" min={10000} step={10000} value={d.max_tokens_per_run} onChange={(e) => setD({ max_tokens_per_run: Number(e.target.value) })} />
              </Field>
              <Field label="Daily token ceiling" htmlFor="rule-ceiling" help="The rule pauses for the night here.">
                <Input id="rule-ceiling" type="number" min={10000} step={100000} value={d.daily_token_ceiling} onChange={(e) => setD({ daily_token_ceiling: Number(e.target.value) })} />
              </Field>
            </div>
            <Field label="Research for" help="Leave empty to research for the clients each threat matches (else the digest workspace).">
              <MultiSelect values={d.workspace_ids} onChange={(v) => setD({ workspace_ids: v })} placeholder="Matching clients"
                options={workspaces.map((w) => ({ value: w.id, label: w.name }))} />
            </Field>
            <Toggle checked={d.enabled} onChange={(v) => setD({ enabled: v })} label="Enabled" />
          </div>
        )}
      </Dialog>
    </Page>
  );
}
