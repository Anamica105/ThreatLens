"use client";

import { Crosshair } from "lucide-react";
import { SkeletonRows } from "@/components/ui/feedback";
import { defaultDialect, isDialect, type Detection, type DialectId, type Variant } from "@/lib/dialects";
import { useApi, useLocalStorage } from "@/lib/hooks";
import { HunterCockpit } from "./cockpit";
import type { ResearchDetail } from "@/lib/types";

/** Dialect + variant shared by every query card on a page. Starts on the client's own dialect; the analyst's last pick
 *  is remembered per browser. */
export function useDialect(ws?: { platforms?: string[]; dialect?: string | null } | null) {
  const fallback = defaultDialect(ws);
  const [picked, setPicked] = useLocalStorage<string | null>(`tl.dialect.${(ws as { id?: string } | null)?.id ?? "all"}`, null);
  const [variant, setVariant] = useLocalStorage<Variant>("tl.variant", "broad");
  const dialect: DialectId = isDialect(picked) ? picked : fallback;
  return { dialect, setDialect: (d: DialectId) => setPicked(d), variant, setVariant, clientDialect: fallback };
}

/** Research Hunts tab: the record's detection opportunities in the Hunter's Cockpit. */
export function ResearchCockpit({ d, ws }: { d: ResearchDetail; ws?: { id?: string; platforms?: string[]; dialect?: string | null } | null }) {
  const { data, error } = useApi<{ detections: Detection[] }>(`/api/research/${d.id}/detections?v=${d.version ?? ""}`);
  if (error) return null;
  if (!data) return <SkeletonRows rows={3} />;
  if (!data.detections.length) return null;
  const rec = d.record;
  const summary = rec.executive_summary || rec.title;
  const first = summary.includes(". ") ? summary.slice(0, summary.indexOf(". ") + 1) : summary;
  const appl = ws?.id ? rec.applicability?.find((a) => a.workspace_id === ws.id) : undefined;
  const who = appl ? `${appl.status.replace(/_/g, " ")} for this client: ${appl.reason}`
    : rec.affected_technologies?.length ? `Affects ${rec.affected_technologies.slice(0, 4).join(", ")}.` : "Check which clients run the affected technology.";
  const act = rec.recommendations?.find((r) => r.horizon === "immediate")?.action
    ?? `Start with the Broad Sweep for ${data.detections[0].title.toLowerCase()}, then confirm hits with Strict.`;
  const vuln = rec.vulnerabilities?.find((v) => v.kev_added) ?? rec.vulnerabilities?.[0];
  return (
    <section className="space-y-3" aria-labelledby="cockpit-h">
      <div>
        <h3 id="cockpit-h" className="flex items-center gap-2 text-h3 font-semibold"><Crosshair className="size-5" />Hunter&apos;s Cockpit</h3>
        <p className="text-body-sm text-fg-muted">Sigma-canonical detections in 12 tools. Broad Sweep for estate-wide first passes, Strict for alerting.</p>
      </div>
      <HunterCockpit id={`research-${d.id}`} ws={ws} detections={data.detections} brief={[first, who, act]}
        prerequisites={(rec.log_sources_required ?? []).map((l) => l.label || l.data_source)}
        reliability={{ codes: rec.corroboration?.codes ?? [], corroborated: rec.corroboration ? rec.corroboration.state === "corroborated" : undefined,
          kev: vuln?.kev_added ? { listed: true, date_added: vuln.kev_added } : null,
          epss: vuln?.epss != null ? { epss: vuln.epss } : null }} />
    </section>
  );
}
