"use client";

import { Radar as RadarIcon, RefreshCw } from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useApp } from "@/components/providers";
import { ClientHuntDrawer, RadarFilterBar, RadarSummary, ThreatCard, ThreatRow } from "@/components/radar/radar";
import { Workbench, WorkbenchItem, useSelection } from "@/components/ui/workbench";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/feedback";
import { Page, PageHeader } from "@/components/ui/layout";
import { relative } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import { threatVisible, type RadarFilters, type RadarResponse } from "@/lib/radar";

/**
 * Threat Radar: the top active threats, what each one impacts, and what each client needs to hunt it.
 *
 *   PageHeader                       title, last computed, refresh
 *   RadarSummary                     active threats · exposed pairs · blind spots · exposed-not-hunted
 *   RadarFilterBar                   client · exposure · hunt readiness · exploitation status
 *   ThreatCard[]                     header (severity, CVEs, exploited badge) → "What it impacts" → client grid
 *     ClientBadge[]                  exposure · log readiness · hunt status; click opens the drawer
 *   ClientHuntDrawer                 why impacted → what is required (sources, fields, permissions) → query → launch
 */
export default function ThreatRadarPage() {
  const { ws } = useApp();
  const { data, error, loading, reload } = useApi<RadarResponse>("/api/radar");
  const [filters, setFilters] = useState<RadarFilters>({ ws, exposure: "exposed", readiness: "any", exploitation: "any" });
  const [open, setOpen] = useState<{ threat: string; ws: string } | null>(null);
  const [selected, setSelected] = useSelection();

  // Follow the global workspace switcher.
  useEffect(() => setFilters((f) => ({ ...f, ws })), [ws]);

  // Deep links from the Dashboard: ?exploitation=cisa_kev|zero_day&exposure=exposed|all&readiness=blind_spot
  useEffect(() => {
    const sp = new URLSearchParams(window.location.search);
    const pick = <T extends string>(k: string, ok: readonly T[]) => { const v = sp.get(k); return ok.includes(v as T) ? (v as T) : undefined; };
    const exploitation = pick("exploitation", ["any", "cisa_kev", "zero_day"] as const);
    const exposure = pick("exposure", ["exposed", "all"] as const);
    const readiness = pick("readiness", ["any", "ready", "blind_spot"] as const);
    if (exploitation || exposure || readiness) setFilters((f) => ({ ...f, ...(exploitation && { exploitation }), ...(exposure && { exposure }), ...(readiness && { readiness }) }));
  }, []);

  // A link to a specific threat (?item=, e.g. from Attack Lab) must show it even if the current filters would hide it.
  useEffect(() => {
    const t = data?.threats.find((x) => x.id === selected);
    if (t && !threatVisible(t, filters)) setFilters({ ws: "all", exposure: "all", readiness: "any", exploitation: "any" });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, selected]);

  const threats = useMemo(() => (data?.threats ?? []).filter((t) => threatVisible(t, filters)), [data, filters]);
  const openThreat = data?.threats.find((t) => t.id === open?.threat) ?? null;
  const openMapping = openThreat?.mappings.find((m) => m.workspace_id === open?.ws) ?? null;
  const close = useCallback(() => setOpen(null), []);

  return (
    <Page>
      <PageHeader title="Threat Radar"
        description="Top active threats, what they impact, and what each client needs to hunt them, mapped to that client's own stack and telemetry."
        actions={<>
          {data && <span className="text-caption text-fg-muted">Computed {relative(data.generated_at)}</span>}
          <Button size="sm" icon={<RefreshCw />} onClick={reload} loading={loading && !!data}>Refresh</Button>
        </>} />

      {error && !data ? <ErrorState error={error} onRetry={reload} /> : !data ? (
        <div className="space-y-4">
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">{[0, 1, 2, 3].map((i) => <Skeleton key={i} className="h-[88px]" />)}</div>
          <Skeleton className="h-12" />
          {[0, 1].map((i) => <Skeleton key={i} className="h-[320px]" />)}
        </div>
      ) : (
        <div className="space-y-4">
          <RadarSummary threats={data.threats.filter((t) => filters.exploitation === "any" || t.exploitation_status.includes(filters.exploitation))} filters={filters} />
          <RadarFilterBar value={filters} onChange={setFilters} workspaces={data.workspaces} />
          {threats.length === 0 ? (
            <EmptyState icon={<RadarIcon />} title="No threats match these filters"
              body="Widen exposure to All, or pick another client or readiness state."
              action={<Button onClick={() => setFilters({ ws: "all", exposure: "all", readiness: "any", exploitation: "any" })}>Clear filters</Button>} />
          ) : (
            <Workbench ids={threats.map((t) => t.id)} selected={selected} onSelect={setSelected}
              detailTitle={(id) => threats.find((t) => t.id === id)?.title}
              list={(current) => threats.map((t) => (
                <WorkbenchItem key={t.id} id={t.id} active={t.id === current} onSelect={setSelected}>
                  <ThreatRow threat={t} filters={filters} />
                </WorkbenchItem>
              ))}
              detail={(id) => {
                const t = threats.find((x) => x.id === id)!;
                return <ThreatCard key={t.id} threat={t} filters={filters} onOpen={(threat, w) => setOpen({ threat, ws: w })} />;
              }} />
          )}
        </div>
      )}

      <ClientHuntDrawer threat={openThreat} mapping={openMapping} onClose={close} />
    </Page>
  );
}
