"use client";

import { MoonStar } from "lucide-react";
import Link from "next/link";
import { useWsHref } from "../providers";
import { Badge, ResultPill } from "../ui/badges";
import { Panel } from "../ui/layout";
import { relative, utc } from "@/lib/format";
import type { ResultStatus } from "@/lib/types";

/** Cross-campaign memory for an actor or malware family (GET /api/library/{actors|malware}/{id} → dossier). */
export interface Dossier {
  timeline: { research_id: string; title: string; date: string | null; status: string; severity: string; workspaces: string[]; auto: boolean }[];
  sectors: { sector: string; label: string; count: number }[];
  active_iocs: { type: string; value: string; verdict: string | null; expires_at: string | null; confidence: number | null; research_ids: string[] }[];
  hunt_outcomes: { research_id: string; workspace_id: string; workspace: string; status: ResultStatus; summary: string; updated_at: string | null }[];
  outcome_counts: Partial<Record<ResultStatus, number>>;
}

export function DossierPanels({ d }: { d?: Dossier }) {
  const wsHref = useWsHref();
  if (!d) return null;
  const maxSector = Math.max(1, ...d.sectors.map((s) => s.count));
  return (
    <>
      <Panel title={`Campaign timeline (${d.timeline.length})`}>
        {d.timeline.length === 0 ? <p className="text-body-sm text-fg-muted">No linked research yet.</p> : (
          <ol className="relative space-y-3 border-l border-line pl-4">
            {d.timeline.map((t) => (
              <li key={t.research_id} className="relative">
                <span aria-hidden className="absolute top-1.5 -left-[21px] size-2.5 rounded-full border-2 border-surface bg-accent" />
                <div className="flex flex-wrap items-center gap-2 text-caption text-fg-muted">
                  <span title={t.date ? utc(t.date) : ""}>{t.date ? utc(t.date, false) : "—"}</span>
                  <span className="font-mono">{t.research_id}</span>
                  <Badge tone="neutral">{t.status.replace("_", " ")}</Badge>
                  {t.auto && <Badge tone="accent"><MoonStar className="mr-0.5 inline size-3 align-[-2px]" />overnight</Badge>}
                </div>
                <Link href={wsHref(`/research/${t.research_id}`)} className="text-[14px] font-semibold hover:underline">{t.title}</Link>
                {t.workspaces.length > 0 && <div className="text-caption text-fg-muted">{t.workspaces.join(", ")}</div>}
              </li>
            ))}
          </ol>
        )}
      </Panel>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel title="Targeted sectors">
          {d.sectors.length === 0 ? <p className="text-body-sm text-fg-muted">No sector signal yet.</p> : (
            <ul className="space-y-2">
              {d.sectors.map((s) => (
                <li key={s.sector} className="text-body-sm">
                  <div className="flex justify-between"><span>{s.label}</span><span className="tabular text-fg-muted">{s.count} run{s.count > 1 ? "s" : ""}</span></div>
                  <div className="mt-1 h-1.5 rounded-full bg-subtle"><div className="h-full rounded-full bg-accent" style={{ width: `${(100 * s.count) / maxSector}%` }} /></div>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Hunt outcomes across clients">
          <div className="mb-2 flex flex-wrap gap-1.5">
            {(Object.entries(d.outcome_counts) as [ResultStatus, number][]).map(([k, n]) => <ResultPill key={k} status={k} suffix={String(n)} />)}
          </div>
          {d.hunt_outcomes.length === 0 ? <p className="text-body-sm text-fg-muted">No hunts recorded.</p> : (
            <ul className="divide-y divide-[var(--border-subtle)] text-body-sm">
              {d.hunt_outcomes.slice(0, 12).map((o) => (
                <li key={`${o.research_id}-${o.workspace_id}`} className="flex flex-wrap items-center gap-2 py-1.5">
                  <ResultPill status={o.status} />
                  <span className="font-semibold">{o.workspace}</span>
                  <Link href={wsHref(`/research/${o.research_id}`)} className="font-mono text-mono-sm text-accent-text hover:underline">{o.research_id}</Link>
                  {o.updated_at && <span className="ml-auto text-caption text-fg-muted">{relative(o.updated_at)}</span>}
                  {o.summary && <p className="w-full text-caption text-fg-muted">{o.summary}</p>}
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <Panel title={`Active IoCs (${d.active_iocs.length})`}>
        <p className="mb-2 text-caption text-fg-muted">Not expired, not benign, not excluded by an analyst. Expired indicators drop out automatically; behavioural hunts stay.</p>
        {d.active_iocs.length === 0 ? <p className="text-body-sm text-fg-muted">No active indicators.</p> : (
          <div className="overflow-x-auto">
            <table className="tl-table w-full">
              <thead><tr><th>Type</th><th>Value</th><th>Verdict</th><th className="num">Confidence</th><th>Expires</th><th>Seen in</th></tr></thead>
              <tbody>
                {d.active_iocs.slice(0, 50).map((i) => (
                  <tr key={`${i.type}-${i.value}`}>
                    <td>{i.type}</td>
                    <td className="max-w-[320px] truncate font-mono text-mono-sm" title={i.value}>{i.value}</td>
                    <td>{i.verdict ?? "—"}</td>
                    <td className="num">{i.confidence ?? "—"}</td>
                    <td className="whitespace-nowrap">{i.expires_at ? utc(i.expires_at, false) : "Never"}</td>
                    <td className="font-mono text-mono-sm">{i.research_ids.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </>
  );
}
