"use client";

import { FlaskConical } from "lucide-react";
import { LabRow, LabView } from "@/components/attack-lab/lab";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { Page, PageHeader } from "@/components/ui/layout";
import { Workbench, WorkbenchItem, useSelection } from "@/components/ui/workbench";
import type { AttackLabEntry, AttackLabSummary } from "@/lib/attack-lab";
import { useApi } from "@/lib/hooks";

/**
 * Attack Lab: emerging attack chains studied end to end.
 *   Workbench list   catalogue (severity, CVEs, status)
 *   Detail           header + Operationalize in Threat Radar → five-stage lifecycle bar (ATT&CK ids)
 *                    → dual pane: theory (how / why missed / sectors / hunt for) | practical (sanitized artifacts + telemetry)
 *                    → hunt queries for the whole chain
 */
export default function AttackLabPage() {
  const { data, error, reload } = useApi<{ entries: AttackLabSummary[] }>("/api/attack-lab");
  const [selected, setSelected] = useSelection();
  const entries = data?.entries ?? [];
  return (
    <Page>
      <PageHeader title="Attack Lab"
        description="Study emerging attacks across their full lifecycle: how each stage works, why defences miss it, what it looks like in your telemetry, and how to hunt it." />
      {error && !data ? <ErrorState error={error} onRetry={reload} /> : !data ? <Skeleton className="h-[480px]" /> : entries.length === 0 ? (
        <EmptyState icon={<FlaskConical />} title="No entries" />
      ) : (
        <Workbench ids={entries.map((e) => e.slug)} selected={selected} onSelect={setSelected}
          detailTitle={(id) => entries.find((e) => e.slug === id)?.title}
          list={(current) => entries.map((e) => (
            <WorkbenchItem key={e.slug} id={e.slug} active={e.slug === current} onSelect={setSelected}><LabRow e={e} /></WorkbenchItem>
          ))}
          detail={(id) => <LabDetail key={id} slug={id} />} />
      )}
    </Page>
  );
}

function LabDetail({ slug }: { slug: string }) {
  const { data, error, reload } = useApi<AttackLabEntry>(`/api/attack-lab/${slug}`);
  if (error && !data) return <ErrorState error={error} onRetry={reload} />;
  if (!data) return <Skeleton className="h-[480px]" />;
  return <LabView e={data} onOperationalized={reload} />;
}
