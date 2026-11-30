"use client";

import { BarChart3, ChevronDown, RefreshCw } from "lucide-react";
import { Adversaries, CoverageHeatmap, FeaturedAttack, PulseStrip, Readiness, TopThreats, type CommandCenter } from "@/components/dashboard/command-center";
import { ProgramMetrics } from "@/components/dashboard/program-metrics";
import { useApp } from "@/components/providers";
import { Button } from "@/components/ui/button";
import { ErrorState, Skeleton } from "@/components/ui/feedback";
import { Page, PageHeader } from "@/components/ui/layout";
import { relative } from "@/lib/format";
import { useApi } from "@/lib/hooks";

/**
 * SOC Threat Operations Command Center.
 *
 *   Morning Operations Pulse     sector threats · overnight digest · hunts & review queue · detection & IoC arsenal
 *   Left 60%                     top active threats (Threat Radar) · ATT&CK coverage heatmap
 *   Right 40%                    featured Attack Lab walkthrough · actors & malware for the sector · readiness & source trust
 *   Program metrics (collapsed)  the period charts: runs, results, severity, coverage, per client
 */
export default function DashboardPage() {
  const { ws, activeWorkspace } = useApp();
  const { data, error, reload } = useApi<CommandCenter>(`/api/dashboard/command-center${ws !== "all" ? `?ws=${encodeURIComponent(ws)}` : ""}`, { interval: 120000 });
  const scope = data?.scope;
  return (
    <Page>
      <PageHeader title="Threat Operations"
        description={<>{activeWorkspace?.name ?? "All workspaces"}{scope ? <> · {scope.label}{scope.basis !== "client" && <> · {scope.research_runs} research run{scope.research_runs === 1 ? "" : "s"}, blended with sector and library intelligence</>}</> : ""}</>}
        actions={<div className="flex items-center gap-2">
          {data && <span className="text-caption text-fg-muted">Updated {relative(data.generated_at)}</span>}
          <Button size="sm" icon={<RefreshCw />} onClick={reload}>Refresh</Button>
        </div>} />
      {error && !data ? <ErrorState error={error} onRetry={reload} /> : !data ? <CommandSkeleton /> : (
        <div className="space-y-6">
          <PulseStrip c={data} />
          <div className="grid gap-6 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
            <div className="min-w-0 space-y-6">
              <TopThreats c={data} />
              <CoverageHeatmap c={data} />
            </div>
            <div className="min-w-0 space-y-6">
              <FeaturedAttack c={data} />
              <Adversaries c={data} />
              <Readiness c={data} />
            </div>
          </div>
          <details className="group rounded-md border border-line bg-surface">
            <summary className="flex cursor-pointer list-none items-center gap-2 px-4 py-3 text-h4 font-semibold">
              <BarChart3 className="size-4 text-fg-muted" />Program metrics
              <span className="text-caption font-normal text-fg-muted">research throughput, results, severity and per-client activity by period</span>
              <ChevronDown className="ml-auto size-4 transition-transform group-open:rotate-180" />
            </summary>
            <div className="border-t border-line p-4"><ProgramMetrics /></div>
          </details>
        </div>
      )}
    </Page>
  );
}

function CommandSkeleton() {
  return (
    <div className="space-y-6" aria-busy="true">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {Array.from({ length: 4 }).map((_, i) => <div key={i} className="rounded-md border border-line bg-surface p-4"><Skeleton className="h-3 w-3/5" /><Skeleton className="mt-3 h-8 w-1/3" /><Skeleton className="mt-3 h-3 w-4/5" /></div>)}
      </div>
      <div className="grid gap-6 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        {[0, 1].map((i) => <div key={i} className="h-80 rounded-md border border-line bg-surface p-4"><Skeleton className="h-3 w-1/4" /><Skeleton className="mt-6 h-56 w-full" /></div>)}
      </div>
    </div>
  );
}
