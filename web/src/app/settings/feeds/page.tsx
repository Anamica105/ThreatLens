"use client";

import { RefreshCw } from "lucide-react";
import { useState } from "react";
import { useApp } from "@/components/providers";
import { Badge, Pill } from "@/components/ui/badges";
import { Button } from "@/components/ui/button";
import { ErrorState, SkeletonRows, useToast } from "@/components/ui/feedback";
import { Page, PageHeader } from "@/components/ui/layout";
import { post } from "@/lib/api";
import { FEED_HEALTH, type FeedHealthStatus } from "@/lib/digest";
import { relative, utc } from "@/lib/format";
import { useApi } from "@/lib/hooks";

const SERVED: Record<string, string> = { network: "Fresh", not_modified: "304 Not Modified (cached)", stale_cache: "Stale cache (last good copy)" };

/** Settings → Feeds: health of every feed the Digest and Source discovery pull. */
export default function FeedsSettings() {
  const { user } = useApp();
  const toast = useToast();
  const canAdmin = user?.role === "lead" || user?.role === "admin";
  const { data, error, reload } = useApi<{ feeds: FeedHealthStatus[]; ingest: { at?: string; feeds_ok?: number; feeds_total?: number } }>("/api/feeds/health", { interval: 30000 });
  const [busy, setBusy] = useState(false);
  const counts = (data?.feeds ?? []).reduce<Record<string, number>>((a, f) => ({ ...a, [f.status]: (a[f.status] ?? 0) + 1 }), {});

  const check = async () => {
    setBusy(true);
    try {
      await post("/api/digest/refresh");
      toast({ tone: "info", message: "Checking every feed in the background (up to a minute with retries)." });
      setTimeout(() => { reload(); setBusy(false); }, 25000);
    } catch (e) {
      toast({ tone: "danger", message: (e as Error).message });
      setBusy(false);
    }
  };

  return (
    <Page>
      <PageHeader crumbs={[{ label: "Settings", href: "/settings" }, { label: "Feeds" }]} title="Feeds"
        description="Each feed is fetched with rotating browser and RSS-reader user agents, conditional requests, retries with backoff and fallback URLs. The SSRF guard is never relaxed."
        actions={canAdmin && <Button size="sm" icon={<RefreshCw className={busy ? "animate-spin" : undefined} />} onClick={check} disabled={busy}>Check all feeds</Button>}>
        {data && (
          <div className="mt-3 flex flex-wrap items-center gap-2 text-body-sm">
            {(["healthy", "degraded", "failing", "unknown"] as const).filter((s) => counts[s]).map((s) => (
              <Pill key={s} tone={FEED_HEALTH[s].tone}>{counts[s]} {FEED_HEALTH[s].label}</Pill>
            ))}
            {data.ingest?.at && <span className="text-fg-muted">Last pull {relative(data.ingest.at)} · {data.ingest.feeds_ok}/{data.ingest.feeds_total} feeds answered</span>}
          </div>
        )}
      </PageHeader>
      {error && !data ? <ErrorState error={error} onRetry={reload} /> : !data ? <SkeletonRows rows={8} /> : (
        <div className="overflow-x-auto rounded-md border border-line bg-surface">
          <table className="tl-table w-full">
            <thead><tr><th>Feed</th><th>Health</th><th>Last successful sync</th><th>Served from</th><th className="num">Items</th><th>Last error</th></tr></thead>
            <tbody>
              {data.feeds.map((f) => (
                <tr key={f.vendor_id}>
                  <td className="max-w-[300px]">
                    <div className="flex flex-wrap items-center gap-1.5 font-semibold">{f.name}
                      {f.government && <Badge tone="info">Government</Badge>}
                      {f.kind === "kev_json" && <Badge tone="danger">KEV JSON</Badge>}
                    </div>
                    <div className="truncate font-mono text-mono-sm text-fg-muted" title={f.url_used ?? f.primary_url}>{f.url_used ?? f.primary_url}</div>
                    {f.fallback_urls.length > 0 && <div className="text-caption text-fg-muted">{f.fallback_urls.length} fallback URL{f.fallback_urls.length > 1 ? "s" : ""}{f.used_fallback && " · using a fallback"}</div>}
                  </td>
                  <td><Pill tone={FEED_HEALTH[f.status]?.tone ?? "muted"}>{FEED_HEALTH[f.status]?.label ?? f.status}</Pill></td>
                  <td className="whitespace-nowrap">{f.last_success ? <span title={utc(f.last_success)}>{relative(f.last_success)}</span> : <span className="text-fg-muted">Never</span>}</td>
                  <td className="text-body-sm">{f.served_from ? SERVED[f.served_from] : "—"}{f.conditional && <div className="text-caption text-fg-muted">ETag / Last-Modified stored</div>}</td>
                  <td className="num">{f.entries ?? "—"}</td>
                  <td className="max-w-[320px] text-body-sm">
                    {f.error ? <>
                      <span className="font-mono text-mono-sm text-danger">{f.error_kind}</span> {f.error}
                      {f.consecutive_failures > 1 && <div className="text-caption text-fg-muted">{f.consecutive_failures} failed pulls in a row</div>}
                      {f.attempts.length > 0 && <div className="text-caption text-fg-muted" title={f.attempts.map((a) => `${a.url} · ${a.ua} · ${a.result}`).join("\n")}>
                        Tried: {f.attempts.map((a) => `${a.ua} → ${a.result}`).join(", ")}
                      </div>}
                    </> : <span className="text-fg-muted">—</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Page>
  );
}
