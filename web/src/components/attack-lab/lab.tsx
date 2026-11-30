"use client";

import clsx from "clsx";
import { BookOpenText, ExternalLink, FlaskConical, Radar, ShieldAlert, Terminal } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { useWsHref } from "../providers";
import { CodeView } from "../research/query-block";
import { AttackChip, Badge, SeverityBadge } from "../ui/badges";
import { Button, CopyButton } from "../ui/button";
import { useToast } from "../ui/feedback";
import { post } from "@/lib/api";
import type { AttackLabEntry, AttackLabSummary } from "@/lib/attack-lab";
import { SECTOR_LABEL } from "@/lib/sectors";

export function LabRow({ e }: { e: AttackLabSummary }) {
  return (
    <span className="block min-w-0">
      <span className="flex flex-wrap items-center gap-1.5">
        <SeverityBadge severity={e.severity} />
        {e.cves.map((c) => <Badge key={c} mono tone="danger">{c}</Badge>)}
        <span className="ml-auto text-caption text-fg-muted">since {e.first_seen}</span>
      </span>
      <span className="mt-1 block text-[14px] font-semibold text-fg">{e.title}</span>
      <span className="mt-0.5 block text-caption text-fg-muted">{e.status} · {e.techniques.length} techniques</span>
    </span>
  );
}

const ARTIFACT_PLATFORM: Record<string, string> = { command: "spl", http: "text", lure: "text", file: "text" };

export function LabView({ e, onOperationalized }: { e: AttackLabEntry; onOperationalized: () => void }) {
  const [stageIdx, setStageIdx] = useState(0);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const router = useRouter();
  const wsHref = useWsHref();
  const s = e.stages[stageIdx];

  const operationalize = async () => {
    setBusy(true);
    try {
      const r = await post<{ threat_id: string }>(`/api/attack-lab/${e.slug}/operationalize`);
      onOperationalized();
      toast({ tone: "success", message: "Added to Threat Radar, scored for every client's sector." });
      router.push(wsHref(`/radar?item=${r.threat_id}`));
    } catch (err) {
      toast({ tone: "danger", message: (err as Error).message });
    } finally {
      setBusy(false);
    }
  };

  return (
    <article className="min-w-0 space-y-4">
      <header className="rounded-md border border-line bg-surface px-4 py-3.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <SeverityBadge severity={e.severity} />
          {e.cves.map((c) => <Badge key={c} mono tone="danger">{c}</Badge>)}
          {e.sectors.map((x) => <Badge key={x} tone="neutral">{SECTOR_LABEL[x]}</Badge>)}
        </div>
        <h2 className="mt-2 text-h2 font-semibold">{e.title}</h2>
        <p className="mt-1 text-body-sm text-fg-strong">{e.summary}</p>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          {e.radar_threat_id ? (
            <Button icon={<Radar />} onClick={() => router.push(wsHref(`/radar?item=${e.radar_threat_id}`))}>Open in Threat Radar</Button>
          ) : (
            <Button variant="primary" icon={<Radar />} onClick={operationalize} loading={busy}>Operationalize in Threat Radar</Button>
          )}
          {e.references.map((r) => (
            <a key={r.url} href={r.url} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-caption text-accent-text hover:underline">
              {r.title}<ExternalLink className="size-3" />
            </a>
          ))}
        </div>
      </header>

      {/* Lifecycle stage bar */}
      <nav aria-label="Attack lifecycle" className="grid grid-cols-5 gap-1">
        {e.stages.map((st, i) => (
          <button key={st.stage} type="button" onClick={() => setStageIdx(i)} aria-current={i === stageIdx ? "step" : undefined}
            className={clsx("group relative min-w-0 rounded-sm border px-2 py-2 text-left transition-colors",
              i === stageIdx ? "border-accent bg-accent-soft" : i < stageIdx ? "border-line bg-subtle" : "border-line bg-surface hover:bg-subtle")}>
            <span className="flex items-center gap-1.5 text-caption font-semibold text-fg-muted">
              <span className={clsx("grid size-5 place-items-center rounded-full text-[11px] tabular", i <= stageIdx ? "bg-accent text-white" : "bg-subtle text-fg-muted")}>{i + 1}</span>
              <span className="truncate">{st.label}</span>
            </span>
            <span className="mt-1 block truncate font-mono text-mono-sm text-fg-muted">{st.techniques.map((t) => t.id).join(" · ")}</span>
          </button>
        ))}
      </nav>

      <div className="flex flex-wrap gap-1.5">
        {s.techniques.map((t) => <AttackChip key={t.id} id={t.id} name={t.name} />)}
      </div>

      {/* Dual-pane learning view */}
      <div className="grid gap-4 xl:grid-cols-2">
        <section className="min-w-0 rounded-md border border-line bg-surface p-4" aria-label="Theory">
          <h3 className="mb-2 flex items-center gap-1.5 text-h4 font-semibold"><BookOpenText className="size-4 text-accent-text" />How &amp; why it works</h3>
          <p className="text-body-sm text-fg-strong">{s.theory.how}</p>
          <h4 className="mt-3 mb-1 flex items-center gap-1.5 text-caption font-semibold text-fg-muted"><ShieldAlert className="size-3.5" />Why perimeter tools miss it</h4>
          <p className="text-body-sm text-fg-strong">{s.theory.why_missed}</p>
          <h4 className="mt-3 mb-1 text-caption font-semibold text-fg-muted">Prime target sectors</h4>
          <div className="flex flex-wrap gap-1">{s.theory.prime_sectors.map((x) => <Badge key={x}>{SECTOR_LABEL[x]}</Badge>)}</div>
          <h4 className="mt-3 mb-1 text-caption font-semibold text-fg-muted">Hunt for</h4>
          <ul className="list-disc space-y-0.5 pl-4 text-body-sm">{s.hunt_hints.map((h) => <li key={h}>{h}</li>)}</ul>
        </section>

        <section className="min-w-0 rounded-md border border-line bg-surface p-4" aria-label="Practical walkthrough">
          <h3 className="mb-2 flex items-center gap-1.5 text-h4 font-semibold"><FlaskConical className="size-4 text-accent-text" />In-the-wild example</h3>
          <p className="mb-2 text-caption text-fg-muted">Sanitized: defanged hosts, documentation IP ranges, truncated or redacted payloads.</p>
          <div className="space-y-3">
            {s.practical.artifacts.map((a, i) => (
              <div key={i} className="overflow-hidden rounded-sm border border-line">
                <div className="flex items-center gap-2 border-b border-line px-3 py-1.5">
                  <Badge tone="warning">{a.kind}</Badge>
                  <span className="min-w-0 flex-1 truncate text-[13px] font-semibold">{a.title}</span>
                </div>
                <CodeView body={a.content} platform={ARTIFACT_PLATFORM[a.kind] ?? "text"} maxLines={10} />
              </div>
            ))}
            {s.practical.telemetry.length > 0 && (
              <div className="overflow-hidden rounded-sm border border-line">
                <div className="flex items-center gap-2 border-b border-line px-3 py-1.5 text-[13px] font-semibold"><Terminal className="size-4 text-fg-muted" />Resulting telemetry</div>
                <ul className="divide-y divide-[var(--border-subtle)] bg-code">
                  {s.practical.telemetry.map((t, i) => (
                    <li key={i} className="px-3 py-2">
                      <div className="mb-0.5 flex items-center gap-1.5">
                        <Badge tone="info">{t.source}{t.event_id ? ` ${t.event_id}` : ""}</Badge>
                        <span className="flex-1" />
                        <CopyButton iconOnly text={t.line} label="Copy log line" />
                      </div>
                      <code className="block font-mono text-mono-sm break-all whitespace-pre-wrap text-fg">{t.line}</code>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </section>
      </div>

      {e.hunt_queries.length > 0 && (
        <section className="rounded-md border border-line bg-surface p-4" aria-label="Hunt queries">
          <h3 className="mb-2 text-h4 font-semibold">Hunt queries for the whole chain</h3>
          <p className="mb-3 text-caption text-fg-muted">
            Placeholders such as <code className="font-mono">{"{src:edr_process}"}</code> become each client&apos;s index (or <code className="font-mono">index=&lt;your_edr_index&gt;</code>) once operationalized.
            {e.radar_threat_id && <> See them per client in <Link className="text-accent-text hover:underline" href={wsHref(`/radar?item=${e.radar_threat_id}`)}>Threat Radar</Link>.</>}
          </p>
          <div className="space-y-3">
            {e.hunt_queries.map((q, i) => (
              <div key={i} className="overflow-hidden rounded-sm border border-line">
                <div className="flex items-center gap-2 border-b border-line px-3 py-1.5">
                  <Badge tone="accent">{q.language.toUpperCase()}</Badge>
                  <span className="min-w-0 flex-1 truncate text-[13px] font-semibold">{q.title}</span>
                  <CopyButton text={q.body} label="Copy" />
                </div>
                <CodeView body={q.body} platform={q.language === "kql" ? "kql_sentinel" : q.language} maxLines={12} />
              </div>
            ))}
          </div>
        </section>
      )}
    </article>
  );
}
