"use client";

import { Info } from "lucide-react";
import { HunterCockpit, type CockpitDetection } from "@/components/hunt/cockpit";
import { Segmented } from "@/components/ui/forms";
import type { AttackLabEntry } from "@/lib/attack-lab";

export type QueryScope = "stage" | "chain";

/** Stage-scoped hunt queries in the Hunter's Cockpit. Follows the diagram's selected stage; "All Stages (Full Chain)"
 *  lists every stage's detections in kill-chain order. Dialect defaults to the active client's own tool. */
export function StageQueries({ e, stageNo, scope, onScope }:
  { e: AttackLabEntry; stageNo: number; scope: QueryScope; onScope: (s: QueryScope) => void; onStage?: (n: number) => void }) {
  const stage = e.stages[stageNo - 1];
  const shown = scope === "stage" ? [{ s: stage, n: stageNo }] : e.stages.map((s, i) => ({ s, n: i + 1 }));
  const detections: CockpitDetection[] = shown.flatMap(({ s, n }) => (s.detections ?? []).map((d) => ({ ...d, stage: s.stage, stage_no: n, stage_label: s.label })));
  const total = e.stages.reduce((a, s) => a + (s.detections?.length ?? 0), 0);
  const notes = shown.filter(({ s }) => !(s.detections ?? []).length && s.detection_note);

  const brief = scope === "stage"
    ? [stage.concept.analogy, `Why defences miss it: ${stage.concept.blind_spot}`,
       stage.hunt_hints.length ? `Hunt for: ${stage.hunt_hints.slice(0, 3).join("; ")}.` : `Attacker gains: ${stage.impact.after}.`]
    : [e.summary, `${total} detections across ${e.stages.length} stages: sweep the entry point first, then follow-on stages.`,
       `Archetype: ${e.archetype_label}${e.cves.length ? ` · ${e.cves.join(", ")}` : ""}.`];
  const prereq = Array.from(new Set(shown.flatMap(({ s }) => s.telemetry.map((t) => `${t.source}${t.event_id ? ` (event ${t.event_id})` : ""}`))));
  const kev = /KEV/i.test(e.status ?? "");

  return (
    <section className="rounded-md border border-line bg-surface p-4" aria-label="Stage hunt queries" id="stage-queries">
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <h3 className="text-h4 font-semibold">Hunter&apos;s Cockpit</h3>
        <Segmented<QueryScope> size="sm" ariaLabel="Query scope" value={scope} onChange={onScope}
          options={[{ value: "stage", label: `Stage ${stageNo}: ${stage.label}` }, { value: "chain", label: `All Stages (Full Chain) · ${total}` }]} />
      </div>
      {notes.map(({ s }) => (
        <p key={s.stage} className="mb-3 flex gap-2 rounded-sm border border-line bg-subtle px-3 py-2 text-body-sm text-fg-muted">
          <Info className="mt-0.5 size-4 shrink-0" />{scope === "chain" ? `${s.label}: ` : ""}{s.detection_note}
        </p>
      ))}
      <HunterCockpit key={`${e.slug}-${scope}-${stageNo}`} id={`lab-${e.slug}-${scope === "stage" ? stage.stage : "chain"}`} brief={brief} prerequisites={prereq} detections={detections}
        emptyNote="No SIEM query applies to this stage (see the note above)."
        reliability={{ codes: kev ? ["A1"] : [], kev: kev ? { listed: true } : null, corroborated: e.verified,
          note: e.origin === "generated" ? "Generated walkthrough: review before relying on it." : e.verified ? "Curated walkthrough." : "Curated · unverified." }} />
    </section>
  );
}
