"use client";

import { Newspaper, RefreshCw, Settings2 } from "lucide-react";
import { useMemo, useState } from "react";
import { BriefingBanner, ClusterCard, ClusterRow } from "@/components/digest/digest";
import { useApp } from "@/components/providers";
import { Button, ButtonLink } from "@/components/ui/button";
import { EmptyState, ErrorState, Skeleton, useToast } from "@/components/ui/feedback";
import { Segmented, Select } from "@/components/ui/forms";
import { Page, PageHeader } from "@/components/ui/layout";
import { Workbench, WorkbenchItem, useSelection } from "@/components/ui/workbench";
import { post } from "@/lib/api";
import type { DigestPage } from "@/lib/digest";
import { useApi, useLocalStorage } from "@/lib/hooks";

/**
 * Daily Emerging-Threat Digest.
 *
 *   PageHeader       window, Refresh feeds (lead/admin), links to Feeds and Automation settings
 *   BriefingBanner   last 24 h: articles → unique threats · auto-researched overnight · client impact
 *   filter row       All / Multi-source / Client match / Auto-researched
 *   ClusterCard[]    Covered by N sources · 2-sentence summary · CVEs/actors · client tech match
 *                    → Sources (N) drawer, and Start research (all N URLs as S1..SN) or Draft Ready · Open Research
 */
export default function DigestPageView() {
  const { user, activeWorkspace } = useApp();
  const toast = useToast();
  const canAdmin = user?.role === "lead" || user?.role === "admin";
  const [hours, setHours] = useLocalStorage("tl.digest.hours", "36");
  const [show, setShow] = useState<"all" | "multi" | "client" | "auto">("all");
  const { data, error, loading, reload } = useApi<DigestPage>(`/api/digest/clusters?hours=${hours}`, { interval: 120000 });
  const [refreshing, setRefreshing] = useState(false);
  const [selected, setSelected] = useSelection();

  const clusters = useMemo(() => (data?.clusters ?? []).filter((c) => {
    if (activeWorkspace && show === "client") return c.impacts.some((i) => i.workspace_id === activeWorkspace.id);
    if (show === "multi") return c.source_count > 1;
    if (show === "client") return c.impacts.length > 0;
    if (show === "auto") return !!c.auto_research;
    return true;
  }), [data, show, activeWorkspace]);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await post("/api/digest/refresh");
      toast({ tone: "info", message: "Pulling every feed in the background. The page updates when it finishes." });
      setTimeout(() => { reload(); setRefreshing(false); }, 20000);
    } catch (e) {
      toast({ tone: "danger", message: (e as Error).message });
      setRefreshing(false);
    }
  };

  return (
    <Page>
      <PageHeader title="Digest"
        description="Every allow-listed vendor and government feed, de-duplicated into one card per threat and ranked by independent corroboration."
        actions={<>
          <Select size="sm" ariaLabel="Window" value={hours} onChange={setHours} className="w-36"
            options={[{ value: "24", label: "Last 24 hours" }, { value: "36", label: "Last 36 hours" }, { value: "48", label: "Last 48 hours" }, { value: "72", label: "Last 72 hours" }, { value: "168", label: "Last 7 days" }]} />
          {canAdmin && <Button size="sm" icon={<RefreshCw className={refreshing ? "animate-spin" : undefined} />} onClick={refresh} disabled={refreshing}>Refresh feeds</Button>}
          <ButtonLink size="sm" href="/settings/automation" icon={<Settings2 />}>Automation</ButtonLink>
        </>} />

      {error && !data ? <ErrorState error={error} onRetry={reload} /> : !data ? (
        <div className="space-y-3"><Skeleton className="h-12" />{[0, 1, 2].map((i) => <Skeleton key={i} className="h-[200px]" />)}</div>
      ) : (
        <div className="space-y-4">
          <BriefingBanner b={data.briefing} ingestAt={data.ingest?.at} />
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Segmented size="sm" ariaLabel="Show" value={show} onChange={setShow} options={[
              { value: "all", label: `All (${data.clusters.length})` },
              { value: "multi", label: "Multi-source" },
              { value: "client", label: activeWorkspace ? `Matches ${activeWorkspace.name}` : "Client match" },
              { value: "auto", label: "Auto-researched" },
            ]} />
            <span className="text-caption text-fg-muted">
              {data.clusters.reduce((n, c) => n + c.source_count, 0)} articles → {data.clusters.length} threats in the last {data.window_hours} h
              {loading && " · updating…"}
            </span>
          </div>
          {clusters.length === 0 ? (
            <EmptyState icon={<Newspaper />} title={data.clusters.length ? "Nothing matches this filter" : "No feed items in this window yet"}
              body={data.clusters.length ? "Pick All to see every threat." : canAdmin ? "Pull the feeds now, or wait for the scheduled ingestion." : "Feeds are pulled on a schedule; check back shortly."}
              action={!data.clusters.length && canAdmin ? <Button icon={<RefreshCw />} onClick={refresh} disabled={refreshing}>Refresh feeds</Button> : undefined} />
          ) : (
            <Workbench ids={clusters.map((c) => c.id)} selected={selected} onSelect={setSelected}
              detailTitle={(id) => clusters.find((c) => c.id === id)?.title}
              list={(current) => clusters.map((c) => (
                <WorkbenchItem key={c.id} id={c.id} active={c.id === current} onSelect={setSelected}>
                  <ClusterRow c={c} rank={data.clusters.indexOf(c) + 1} />
                </WorkbenchItem>
              ))}
              detail={(id) => {
                const c = clusters.find((x) => x.id === id)!;
                return <ClusterCard key={c.id} c={c} rank={data.clusters.indexOf(c) + 1} defaultOpen />;
              }} />
          )}
        </div>
      )}
    </Page>
  );
}
