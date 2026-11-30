"use client";

import { Crosshair } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badges";
import { SkeletonRows } from "@/components/ui/feedback";
import { defaultDialect, isDialect, type Detection, type DialectId, type Variant } from "@/lib/dialects";
import { useApi, useLocalStorage } from "@/lib/hooks";
import { QuerySwitcher } from "./query-switcher";

/** Dialect + variant shared by every query card on a page. Starts on the client's own dialect; the analyst's last pick
 *  is remembered per browser. */
export function useDialect(ws?: { platforms?: string[]; dialect?: string | null } | null) {
  const fallback = defaultDialect(ws);
  const [picked, setPicked] = useLocalStorage<string | null>(`tl.dialect.${(ws as { id?: string } | null)?.id ?? "all"}`, null);
  const [variant, setVariant] = useLocalStorage<Variant>("tl.variant", "broad");
  const dialect: DialectId = isDialect(picked) ? picked : fallback;
  return { dialect, setDialect: (d: DialectId) => setPicked(d), variant, setVariant, clientDialect: fallback };
}

export function DetectionCard({ det, dialect, onDialect, variant, onVariant }:
  { det: Detection; dialect: DialectId; onDialect: (d: DialectId) => void; variant: Variant; onVariant: (v: Variant) => void }) {
  return (
    <article className="space-y-2" id={`det-${det.id}`}>
      <header className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-mono-sm text-fg-muted">{det.id}</span>
        <h4 className="text-h4 font-semibold">{det.title}</h4>
        <Badge tone="muted">{det.category_label}</Badge>
        {det.technique_ids.map((t) => <Badge key={t} tone="accent" mono>{t}</Badge>)}
      </header>
      {det.logic && <p className="text-body-sm text-fg-strong">{det.logic}</p>}
      <QuerySwitcher queries={det.queries} dialect={dialect} onDialect={onDialect} variant={variant} onVariant={onVariant}
        same={det.same} summaries={{ broad: det.broad_summary, strict: det.strict_summary }} />
      {det.fp_notes && <p className="text-caption text-fg-muted"><span className="font-semibold">False positives:</span> {det.fp_notes}</p>}
    </article>
  );
}

/** Every detection opportunity of a research record, Sigma-canonical, in 12 dialects × Broad / Strict. */
export function PrecisionDetections({ researchId, ws, version }: { researchId: string; ws?: { id?: string; platforms?: string[]; dialect?: string | null } | null; version?: number | string }) {
  const { data, error } = useApi<{ detections: Detection[] }>(`/api/research/${researchId}/detections?v=${version ?? ""}`);
  const { dialect, setDialect, variant, setVariant } = useDialect(ws);
  const [ready, setReady] = useState(false);
  useEffect(() => setReady(true), []);
  if (error) return null;
  if (!data || !ready) return <SkeletonRows rows={3} />;
  if (!data.detections.length) return null;
  return (
    <section className="space-y-4" aria-labelledby="precision-h">
      <div>
        <h3 id="precision-h" className="flex items-center gap-2 text-h3 font-semibold"><Crosshair className="size-5" />Precision detections</h3>
        <p className="text-body-sm text-fg-muted">Sigma-canonical, transpiled deterministically to 12 tools and linted. Broad Sweep keeps the anchor
          conditions for estate-wide hunting; Strict adds every condition and exclusion.</p>
      </div>
      {data.detections.map((det) => (
        <DetectionCard key={det.id} det={det} dialect={dialect} onDialect={setDialect} variant={variant} onVariant={setVariant} />
      ))}
    </section>
  );
}
