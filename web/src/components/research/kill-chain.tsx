"use client";

import clsx from "clsx";
import { Activity, Gauge, X } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { useWsHref } from "../providers";
import { Badge, Pill } from "../ui/badges";
import { Button } from "../ui/button";
import { Skeleton } from "../ui/feedback";
import { Drawer } from "../ui/overlay";
import { relative } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import type { Tactic } from "@/lib/types";

/**
 * Interactive ATT&CK kill-chain bar: one chevron per tactic in progression order, lit where the record maps
 * techniques (count shown). Clicking a tactic filters the Hunts and IoCs tabs; clicking it again clears the filter.
 */
export function KillChainBar({ tactics, selected, onSelect }:
  { tactics: Tactic[]; selected: string | null; onSelect: (tacticId: string | null) => void }) {
  const max = Math.max(1, ...tactics.map((t) => t.count ?? 0));
  const lit = tactics.filter((t) => (t.count ?? 0) > 0).length;
  return (
    <nav aria-label={`ATT&CK kill chain: ${lit} of ${tactics.length} tactics observed`} className="min-w-0">
      <ol className="flex min-w-0 gap-[3px] overflow-x-auto pb-1">
        {tactics.map((t, i) => {
          const n = t.count ?? 0;
          const sel = selected === t.id;
          const intensity = n ? 0.35 + 0.65 * (n / max) : 0;
          return (
            <li key={t.id} className="min-w-[64px] flex-1">
              <button type="button" disabled={!n} onClick={() => onSelect(sel ? null : t.id)} aria-pressed={sel}
                title={`${t.name}: ${n} technique${n === 1 ? "" : "s"}${n ? (sel ? " · click to clear" : " · click to filter Hunts and IoCs") : ""}`}
                className={clsx("relative flex h-11 w-full flex-col justify-center px-2.5 text-left transition-[filter,transform] duration-[var(--motion-fast)]",
                  "[clip-path:polygon(0_0,calc(100%-8px)_0,100%_50%,calc(100%-8px)_100%,0_100%,8px_50%)]",
                  i === 0 && "[clip-path:polygon(0_0,calc(100%-8px)_0,100%_50%,calc(100%-8px)_100%,0_100%)] rounded-l-sm",
                  n ? "cursor-pointer hover:brightness-110" : "cursor-default", sel && "-translate-y-[1px]")}
                style={{ background: n ? `color-mix(in srgb, var(--accent) ${Math.round(intensity * 100)}%, var(--bg-subtle))` : "var(--bg-subtle)",
                         boxShadow: sel ? "inset 0 -3px 0 var(--focus-ring)" : undefined }}>
                <span className={clsx("truncate pl-1 text-[11px] font-semibold leading-4", n ? (intensity > 0.6 ? "text-white" : "text-fg") : "text-fg-faint")}>{t.short}</span>
                <span className={clsx("pl-1 text-[11px] leading-3 tabular", n ? (intensity > 0.6 ? "text-white/85" : "text-fg-muted") : "text-fg-faint")}>{n || "—"}</span>
              </button>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

/** Chip shown above the Hunts / IoCs lists while a kill-chain filter is active. */
export function TacticFilterChip({ tactic, count, total, noun, onClear }:
  { tactic: Tactic | undefined; count: number; total: number; noun: string; onClear: () => void }) {
  if (!tactic) return null;
  return (
    <div className="mb-3 flex flex-wrap items-center gap-2 rounded-sm border border-accent bg-accent-soft px-3 py-1.5 text-body-sm">
      <span>Kill-chain filter: <b>{tactic.name}</b> · {count} of {total} {noun}</span>
      <button type="button" onClick={onClear} className="ml-auto inline-flex items-center gap-1 text-caption font-semibold text-accent-text hover:underline">
        <X className="size-3.5" />Clear
      </button>
    </div>
  );
}

interface RunInfo {
  id: string; status: string; mode: string; stage: string; started_at: string | null; finished_at: string | null; tokens: number;
  stages: { id: string; label: string; state: string; message?: string }[];
  logs: { id: number; stage: string; level: string; message: string; created_at: string }[];
  budget: { max_minutes: number; max_tokens: number; elapsed_minutes: number; tokens: number; pct_time: number; pct_tokens: number; state: string; enforced: boolean };
}

/** Pipeline details (stages, Time / Tokens meters, logs) tucked behind one header button. */
export function RunDetailsButton({ runId, researchId }: { runId: string | null | undefined; researchId: string }) {
  const [open, setOpen] = useState(false);
  if (!runId) return null;
  return (
    <>
      <Button icon={<Activity />} onClick={() => setOpen(true)}>Run details</Button>
      <Drawer open={open} onClose={() => setOpen(false)} title="Run details" subtitle={runId} width={560}>
        {open && <RunDetails runId={runId} researchId={researchId} />}
      </Drawer>
    </>
  );
}

function Meter({ label, pct, detail, enforced }: { label: string; pct: number; detail: string; enforced?: boolean }) {
  const tone = pct >= 100 ? "var(--danger)" : pct >= 80 ? "var(--warning)" : "var(--success)";
  return (
    <div>
      <div className="flex justify-between text-caption"><span className="font-semibold">{label}</span><span className="tabular text-fg-muted">{detail}{enforced ? " · enforced" : ""}</span></div>
      <div className="mt-1 h-2 rounded-full bg-subtle"><div className="h-full rounded-full" style={{ width: `${Math.min(100, pct)}%`, background: tone }} /></div>
    </div>
  );
}

function RunDetails({ runId, researchId }: { runId: string; researchId: string }) {
  const wsHref = useWsHref();
  const { data } = useApi<RunInfo>(`/api/runs/${runId}`);
  if (!data) return <Skeleton className="h-64" />;
  const b = data.budget;
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2 text-body-sm">
        <Pill tone={data.status === "done" ? "success" : data.status === "failed" ? "danger" : "info"}>{data.status}</Pill>
        <Badge>{data.mode === "offline" ? "Offline mode" : data.mode}</Badge>
        {data.finished_at && <span className="text-fg-muted">finished {relative(data.finished_at)}</span>}
        <Link href={wsHref(`/research/${researchId}/run`)} className="ml-auto text-caption font-semibold text-accent-text hover:underline">Open full run view</Link>
      </div>
      <section className="space-y-3">
        <h3 className="flex items-center gap-1.5 text-h4 font-semibold"><Gauge className="size-4" />Budget</h3>
        <Meter label="Time" pct={b.pct_time} detail={`${b.elapsed_minutes.toFixed(1)} / ${b.max_minutes} min`} enforced={b.enforced} />
        <Meter label="Tokens" pct={b.pct_tokens} detail={`${b.tokens.toLocaleString()} / ${b.max_tokens.toLocaleString()}`} enforced={b.enforced} />
      </section>
      <section>
        <h3 className="mb-2 text-h4 font-semibold">Stages</h3>
        <ol className="grid grid-cols-2 gap-1.5 text-body-sm">
          {data.stages.map((s, i) => (
            <li key={s.id} className="flex items-center gap-2 rounded-sm border border-line px-2 py-1" title={s.message}>
              <span className="w-4 text-caption tabular text-fg-muted">{i + 1}</span>
              <span className="min-w-0 flex-1 truncate">{s.label}</span>
              <Badge tone={s.state === "done" ? "success" : s.state === "failed" ? "danger" : s.state === "running" ? "info" : "muted"}>{s.state}</Badge>
            </li>
          ))}
        </ol>
      </section>
      <section>
        <h3 className="mb-2 text-h4 font-semibold">Pipeline log ({data.logs.length})</h3>
        <ul className="max-h-[360px] space-y-0.5 overflow-y-auto rounded-sm bg-code p-2 font-mono text-mono-sm">
          {data.logs.map((l) => (
            <li key={l.id} className={clsx(l.level === "error" ? "text-danger" : l.level === "warn" ? "text-warning" : "text-fg-strong")}>
              <span className="text-fg-faint">[{l.stage}]</span> {l.message}
            </li>
          ))}
          {data.logs.length === 0 && <li className="text-fg-muted">No log lines.</li>}
        </ul>
      </section>
    </div>
  );
}
