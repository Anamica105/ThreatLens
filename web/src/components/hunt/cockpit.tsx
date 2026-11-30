"use client";

import clsx from "clsx";
import { CheckSquare, ClipboardList, Crosshair, Flame, Gauge, ShieldCheck, Square } from "lucide-react";
import { useMemo, useState } from "react";
import { useApp } from "@/components/providers";
import { Badge, Pill } from "@/components/ui/badges";
import { ReliabilityBadge } from "@/components/ui/reliability";
import type { Detection, DialectId, Variant } from "@/lib/dialects";
import { DIALECTS } from "@/lib/dialects";
import { useLocalStorage } from "@/lib/hooks";
import type { ReliabilityCode } from "@/lib/sources";
import { useDialect } from "./precision-detections";
import { QuerySwitcher } from "./query-switcher";

export interface CockpitReliability {
  codes: (ReliabilityCode | string)[];
  kev?: { listed: boolean; date_added?: string | null; due_date?: string | null; ransomware?: string | null } | null;
  epss?: { epss: number; percentile?: number | null; date?: string | null } | null;
  corroborated?: boolean;
  note?: string;
}

export interface CockpitDetection extends Detection { stage?: string; stage_no?: number; stage_label?: string }

/** Hunter's Cockpit: left = 3-bullet hunt brief, prerequisites checklist, source reliability; right = detection picker
 *  and the multi-tool query switcher (Broad / Strict, auto-selected to the client's dialect, one-click copy). */
export function HunterCockpit({ id, brief, prerequisites = [], reliability, detections, left, emptyNote, ws, defaultVariant }: {
  /** Start on this variant for this cockpit (e.g. Broad Sweep for zero-days) instead of the analyst's last pick. */
  defaultVariant?: Variant;
  id: string; brief: string[]; prerequisites?: string[]; reliability?: CockpitReliability; detections: CockpitDetection[];
  left?: React.ReactNode; emptyNote?: string; ws?: { id?: string; platforms?: string[]; dialect?: string | null } | null;
}) {
  const { activeWorkspace } = useApp();
  const client = ws ?? activeWorkspace;
  const { dialect, setDialect, variant: storedVariant, setVariant: storeVariant, clientDialect } = useDialect(client);
  const [localVariant, setLocalVariant] = useState<Variant | undefined>(defaultVariant);
  const variant = localVariant ?? storedVariant;
  const setVariant = (v: Variant) => (defaultVariant ? setLocalVariant(v) : storeVariant(v));
  const [pick, setPick] = useState(0);
  const det = detections[Math.min(pick, detections.length - 1)];

  // Checklist: the caller's prerequisites plus the selected dialect's log sources and prerequisites for these detections.
  const items = useMemo(() => {
    const out = [...prerequisites];
    for (const d of detections) {
      for (const g of d.queries[dialect]?.gotchas ?? []) {
        const t = g.kind === "log_source" ? (g.text.startsWith("—") ? null : `${DIALECTS[dialect].label} log source: ${g.text}`) : g.kind === "prerequisite" ? g.text : null;
        if (t && !out.includes(t)) out.push(t);
      }
    }
    return out;
  }, [prerequisites, detections, dialect]);

  return (
    <div className="grid min-w-0 gap-4 lg:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]" data-cockpit={id}>
      <aside className="min-w-0 space-y-4">
        <Panel icon={<Crosshair />} title="Hunt brief">
          <ul className="space-y-1.5 text-body-sm">
            {brief.slice(0, 3).map((b, i) => (
              <li key={i} className="flex gap-2"><span className="mt-0.5 grid size-4 shrink-0 place-items-center rounded-full bg-accent text-[10px] font-bold text-white">{i + 1}</span>{b}</li>
            ))}
          </ul>
        </Panel>
        {reliability && <ReliabilityPanel r={reliability} />}
        {items.length > 0 && <Checklist id={`${id}:${dialect}`} items={items} />}
        {left}
      </aside>

      <section className="min-w-0 space-y-3" aria-label="Hunt queries">
        {detections.length === 0 ? (
          <p className="rounded-md border border-line bg-subtle px-3 py-3 text-body-sm text-fg-muted">{emptyNote ?? "No detections for this selection."}</p>
        ) : (
          <>
            {detections.length > 1 && (
              <div className="flex flex-wrap gap-1.5" role="listbox" aria-label="Detections">
                {detections.map((d, i) => (
                  <button key={`${d.stage ?? ""}-${d.id}`} role="option" aria-selected={i === pick} onClick={() => setPick(i)}
                    className={clsx("max-w-full truncate rounded-sm border px-2 py-1 text-left text-caption",
                      i === pick ? "border-accent bg-accent-soft font-semibold text-accent-text" : "border-line text-fg-muted hover:border-line-hover hover:text-fg")}>
                    {d.stage_no ? <span className="mr-1 font-mono">S{d.stage_no}</span> : null}{d.title}
                  </button>
                ))}
              </div>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <h4 className="text-h4 font-semibold">{det.title}</h4>
              <Badge tone="muted">{det.category_label}</Badge>
              {det.technique_ids.map((t) => <Badge key={t} tone="accent" mono>{t}</Badge>)}
              {dialect === clientDialect && client && <span className="text-caption text-fg-muted">client dialect</span>}
            </div>
            {det.logic && <p className="text-body-sm text-fg-strong">{det.logic}</p>}
            <QuerySwitcher queries={det.queries} dialect={dialect} onDialect={(d: DialectId) => setDialect(d)} variant={variant} onVariant={setVariant}
              same={det.same} summaries={{ broad: det.broad_summary, strict: det.strict_summary }} />
            {det.fp_notes && <p className="text-caption text-fg-muted"><span className="font-semibold">False positives:</span> {det.fp_notes}</p>}
          </>
        )}
      </section>
    </div>
  );
}

function Panel({ icon, title, children }: { icon: React.ReactNode; title: string; children: React.ReactNode }) {
  return (
    <div className="rounded-md border border-line bg-surface p-3">
      <h4 className="mb-2 flex items-center gap-1.5 text-caption font-semibold tracking-wide text-fg-muted uppercase [&_svg]:size-3.5">{icon}{title}</h4>
      {children}
    </div>
  );
}

function ReliabilityPanel({ r }: { r: CockpitReliability }) {
  return (
    <Panel icon={<ShieldCheck />} title="Source reliability">
      <div className="flex flex-wrap items-center gap-1.5">
        {r.kev?.listed && <Pill tone="danger" icon={<Flame />}>CISA KEV{r.kev.date_added ? ` · ${r.kev.date_added}` : ""}</Pill>}
        {r.epss && <Pill tone={r.epss.epss >= 0.5 ? "danger" : r.epss.epss >= 0.1 ? "warning" : "muted"} icon={<Gauge />}>
          EPSS {(r.epss.epss * 100).toFixed(1)}%{r.epss.percentile != null ? ` · p${Math.round(r.epss.percentile * 100)}` : ""}</Pill>}
        {r.codes.map((c) => <ReliabilityBadge key={c} code={c} />)}
        {!r.codes.length && !r.kev?.listed && <span className="text-caption text-fg-muted">No rated sources</span>}
      </div>
      {r.kev?.due_date && <p className="mt-2 text-caption text-danger">KEV remediation due {r.kev.due_date}{r.kev.ransomware === "Known" ? " · used in ransomware campaigns" : ""}</p>}
      {r.corroborated === false && <p className="mt-2 text-caption text-warning">Single-source unverified: verify before hunting.</p>}
      {r.note && <p className="mt-2 text-caption text-fg-muted">{r.note}</p>}
    </Panel>
  );
}

function Checklist({ id, items }: { id: string; items: string[] }) {
  const [done, setDone] = useLocalStorage<string[]>(`tl.prereq.${id}`, []);
  return (
    <Panel icon={<ClipboardList />} title={`Prerequisites · ${done.filter((d) => items.includes(d)).length}/${items.length}`}>
      <ul className="space-y-1.5">
        {items.map((t) => {
          const on = done.includes(t);
          return (
            <li key={t}>
              <button type="button" role="checkbox" aria-checked={on} onClick={() => setDone(on ? done.filter((x) => x !== t) : [...done, t])}
                className={clsx("flex w-full gap-2 text-left text-caption", on ? "text-fg-muted line-through" : "text-fg-strong")}>
                {on ? <CheckSquare className="mt-0.5 size-3.5 shrink-0 text-success" /> : <Square className="mt-0.5 size-3.5 shrink-0" />}{t}
              </button>
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}
