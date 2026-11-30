"use client";

import { FlaskConical, Plus, Sparkles } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { LabRow, LabView } from "@/components/attack-lab/lab";
import { Button } from "@/components/ui/button";
import { Alert, EmptyState, ErrorState, Skeleton, Spinner, useToast } from "@/components/ui/feedback";
import { Input } from "@/components/ui/forms";
import { Page, PageHeader } from "@/components/ui/layout";
import { Workbench, WorkbenchItem, useSelection } from "@/components/ui/workbench";
import { post } from "@/lib/api";
import type { AttackLabEntry, AttackLabSummary } from "@/lib/attack-lab";
import { useApi } from "@/lib/hooks";

/**
 * Attack Lab.
 *   Study bar        any threat name, CVE, malware family or blog URL → Build visual walkthrough (any role)
 *   Workbench list   generated (User Generated · Offline Archetype / AI Synthesized · Verified) + curated library
 *   Detail           header + Operationalize → SVG attack-cycle diagram (click / Auto-Play) → three analyst cards
 *                    (what happens & blind spot · what the analyst sees · what the attacker gains) → hunt queries
 */
export default function AttackLabPage() {
  const params = useSearchParams();
  const toast = useToast();
  const [selected, setSelected] = useSelection();
  const [query, setQuery] = useState("");
  const [building, setBuilding] = useState(false);
  const { data, error, reload } = useApi<{ entries: AttackLabSummary[] }>("/api/attack-lab");
  const entries = data?.entries ?? [];
  const pending = entries.some((e) => e.state === "pending");
  const started = useRef(false);

  useEffect(() => {  // refresh while anything is building
    if (!pending) return;
    const t = setInterval(reload, 2500);
    return () => clearInterval(t);
  }, [pending, reload]);

  const study = useCallback(async (q: string, researchId?: string | null) => {
    if (q.trim().length < 3) return;
    setBuilding(true);
    try {
      const r = await post<{ slug: string; state: string }>("/api/attack-lab/generate", { query: q.trim(), research_id: researchId || null });
      await reload();
      setSelected(r.slug);
      setQuery("");
      if (r.state === "pending") toast({ tone: "info", message: "Building the walkthrough: gathering KEV, NVD, feed and research facts…" });
    } catch (e) {
      toast({ tone: "danger", message: (e as Error).message });
    } finally {
      setBuilding(false);
    }
  }, [reload, setSelected, toast]);

  // "Send to Attack Lab" from the Digest / research pages: /attack-lab?study=<query>&research=<id>
  useEffect(() => {
    const q = params.get("study");
    if (q && !started.current) {
      started.current = true;
      study(q, params.get("research"));
    }
  }, [params, study]);

  return (
    <Page>
      <PageHeader title="Attack Lab"
        description="Study any attack end to end: a visual attack cycle, what each step looks like in your telemetry, and what the attacker gains." />
      <form className="mb-4 flex flex-wrap items-center gap-2 rounded-md border border-accent bg-accent-soft p-3"
        onSubmit={(ev) => { ev.preventDefault(); study(query); }}>
        <Plus className="size-5 text-accent-text" />
        <span className="text-h4 font-semibold">Study new attack</span>
        <Input className="min-w-[260px] flex-1" value={query} onChange={(ev) => setQuery(ev.target.value)} aria-label="Threat, CVE, malware or URL"
          placeholder="Threat name, CVE-2026-…, malware family or a blog URL" />
        <Button type="submit" variant="primary" icon={building ? <Spinner size={16} /> : <Sparkles />} disabled={building || query.trim().length < 3}>
          Build visual walkthrough
        </Button>
      </form>

      {error && !data ? <ErrorState error={error} onRetry={reload} /> : !data ? <Skeleton className="h-[480px]" /> : entries.length === 0 ? (
        <EmptyState icon={<FlaskConical />} title="No walkthroughs yet" />
      ) : (
        <Workbench ids={entries.map((e) => e.slug)} selected={selected} onSelect={setSelected}
          detailTitle={(id) => entries.find((e) => e.slug === id)?.title}
          list={(current) => entries.map((e) => (
            <WorkbenchItem key={e.slug} id={e.slug} active={e.slug === current} onSelect={setSelected}><LabRow e={e} /></WorkbenchItem>
          ))}
          detail={(id) => <LabDetail key={`${id}-${entries.find((e) => e.slug === id)?.state}`} slug={id} onChanged={reload}
            onDeleted={() => { setSelected(null); reload(); }} />} />
      )}
    </Page>
  );
}

function LabDetail({ slug, onChanged, onDeleted }: { slug: string; onChanged: () => void; onDeleted: () => void }) {
  const { data, error, reload } = useApi<AttackLabEntry>(`/api/attack-lab/${slug}`);
  if (error && !data) return <ErrorState error={error} onRetry={reload} />;
  if (!data) return <Skeleton className="h-[480px]" />;
  if (data.state === "pending") {
    return (
      <div className="grid h-64 place-items-center rounded-md border border-dashed border-line-strong text-center">
        <div><Spinner size={24} /><p className="mt-2 text-body-sm text-fg-muted">Building “{data.generation?.query}”: gathering facts, choosing the attack archetype, sanitizing examples…</p></div>
      </div>
    );
  }
  if (data.state === "failed") return <Alert tone="danger" title="This walkthrough could not be built">{data.error}</Alert>;
  return <LabView e={data} onChanged={() => { reload(); onChanged(); }} onDeleted={onDeleted} />;
}
