"use client";

import { Info } from "lucide-react";
import { DetectionCard, useDialect } from "@/components/hunt/precision-detections";
import { useApp } from "@/components/providers";
import { Segmented } from "@/components/ui/forms";
import type { AttackLabEntry } from "@/lib/attack-lab";

export type QueryScope = "stage" | "chain";

/** Stage-scoped hunt queries. Follows the diagram's selected stage; "All Stages (Full Chain)" lists every stage's
 *  detections in kill-chain order. Dialect defaults to the active client's own tool. */
export function StageQueries({ e, stageNo, scope, onScope, onStage }:
  { e: AttackLabEntry; stageNo: number; scope: QueryScope; onScope: (s: QueryScope) => void; onStage: (n: number) => void }) {
  const { activeWorkspace } = useApp();
  const { dialect, setDialect, variant, setVariant } = useDialect(activeWorkspace);
  const stage = e.stages[stageNo - 1];
  const shown = scope === "stage" ? [{ s: stage, n: stageNo }] : e.stages.map((s, i) => ({ s, n: i + 1 }));
  const total = e.stages.reduce((a, s) => a + (s.detections?.length ?? 0), 0);

  return (
    <section className="rounded-md border border-line bg-surface p-4" aria-label="Stage hunt queries" id="stage-queries">
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <h3 className="text-h4 font-semibold">Hunt queries</h3>
        <Segmented<QueryScope> size="sm" ariaLabel="Query scope" value={scope} onChange={onScope}
          options={[{ value: "stage", label: `Stage ${stageNo}: ${stage.label}` }, { value: "chain", label: `All Stages (Full Chain) · ${total}` }]} />
      </div>
      <p className="mb-4 text-caption text-fg-muted">
        Each stage hunts its own behaviour. Sigma-canonical, transpiled to 12 tools; Broad Sweep for estate-wide first passes, Strict for alerting.
      </p>
      <div className="space-y-6">
        {shown.map(({ s, n }) => (
          <div key={s.stage} className="space-y-4" data-stage={s.stage}>
            {scope === "chain" && (
              <button type="button" onClick={() => onStage(n)}
                className="flex items-center gap-2 text-body-sm font-semibold text-accent-text hover:underline">
                <span className="grid size-5 place-items-center rounded-full bg-accent text-[11px] font-bold text-white">{n}</span>{s.label}
              </button>
            )}
            {(s.detections ?? []).length > 0 ? s.detections!.map((det) => (
              <DetectionCard key={`${s.stage}-${det.id}`} det={det} dialect={dialect} onDialect={setDialect} variant={variant} onVariant={setVariant} />
            )) : (
              <p className="flex gap-2 rounded-sm border border-line bg-subtle px-3 py-2 text-body-sm text-fg-muted">
                <Info className="mt-0.5 size-4 shrink-0" />{s.detection_note ?? "No SIEM query applies to this stage."}
              </p>
            )}
          </div>
        ))}
      </div>
    </section>
  );
}
