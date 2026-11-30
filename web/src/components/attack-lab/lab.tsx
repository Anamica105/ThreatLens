"use client";

import clsx from "clsx";
import {
  ArrowRight, BadgeCheck, BookOpenText, Bot, ChevronLeft, ChevronRight, Crosshair, ExternalLink, Eye, Layers, Loader2, Pause, Play,
  Radar, ShieldAlert, Terminal, Trash2, TriangleAlert, User, Workflow,
} from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { useApp, useWsHref } from "../providers";
import { CodeView } from "../research/query-block";
import { AttackChip, Badge, SeverityBadge } from "../ui/badges";
import { Button, CopyButton } from "../ui/button";
import { useToast } from "../ui/feedback";
import { AttackCycleDiagram } from "./diagram";
import { Mockup } from "./mockups";
import { api, post } from "@/lib/api";
import type { AttackLabEntry, AttackLabSummary } from "@/lib/attack-lab";
import { relative } from "@/lib/format";
import { SECTOR_LABEL } from "@/lib/sectors";

/** Provenance badges: who made it and how. */
export function LabBadges({ e }: { e: Pick<AttackLabSummary, "origin" | "verified" | "generation" | "state"> }) {
  if (e.origin === "curated") return <Badge tone={e.verified ? "success" : "warning"}>{e.verified ? "Curated" : "Curated · unverified"}</Badge>;
  return (
    <>
      <Badge tone="accent"><User className="mr-0.5 inline size-3 align-[-2px]" />User Generated</Badge>
      {e.state === "ready" && e.generation?.mode && (
        e.generation.mode === "llm" ? <Badge tone="info"><Bot className="mr-0.5 inline size-3 align-[-2px]" />AI Synthesized</Badge> : <Badge tone="neutral"><Layers className="mr-0.5 inline size-3 align-[-2px]" />Offline Archetype</Badge>
      )}
      {e.verified && <Badge tone="success"><BadgeCheck className="mr-0.5 inline size-3 align-[-2px]" />Verified</Badge>}
    </>
  );
}

export function LabRow({ e }: { e: AttackLabSummary }) {
  return (
    <span className="block min-w-0">
      <span className="flex flex-wrap items-center gap-1.5">
        {e.state === "pending" ? <Badge tone="info"><Loader2 className="size-3 animate-spin" />Building…</Badge>
          : e.state === "failed" ? <Badge tone="danger">Failed</Badge> : <SeverityBadge severity={e.severity} />}
        <LabBadges e={e} />
        {e.cves.slice(0, 1).map((c) => <Badge key={c} mono tone="danger">{c}</Badge>)}
      </span>
      <span className="mt-1 block text-[14px] font-semibold text-fg">{e.title}</span>
      <span className="mt-0.5 block truncate text-caption text-fg-muted">
        {e.state === "failed" ? e.error : e.state === "pending" ? `Gathering facts for “${e.generation?.query}”` : `${e.status} · ${e.techniques.length} techniques`}
      </span>
    </span>
  );
}

const PLAY_MS = 3200;

export function LabView({ e, onChanged, onDeleted }: { e: AttackLabEntry; onChanged: () => void; onDeleted: () => void }) {
  const [stageNo, setStageNo] = useState(1);
  const [playing, setPlaying] = useState(false);
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const router = useRouter();
  const wsHref = useWsHref();
  const { user } = useApp();
  const canCurate = user?.role === "lead" || user?.role === "admin";
  const s = e.stages[stageNo - 1];

  useEffect(() => {
    if (!playing) return;
    const t = setInterval(() => setStageNo((n) => (n >= 5 ? (setPlaying(false), 5) : n + 1)), PLAY_MS);
    return () => clearInterval(t);
  }, [playing]);

  const toRadar = async () => {
    setBusy(true);
    try {
      const r = e.radar_threat_id ? { threat_id: e.radar_threat_id } : await post<{ threat_id: string }>(`/api/attack-lab/${e.slug}/operationalize`);
      onChanged();
      router.push(wsHref(`/radar?item=${r.threat_id}`));
    } catch (err) { toast({ tone: "danger", message: (err as Error).message }); } finally { setBusy(false); }
  };
  const verify = async (v: boolean) => {
    try { await post(`/api/attack-lab/${e.slug}/verify?verified=${v}`); onChanged(); toast({ tone: "success", message: v ? "Verified for the shared library" : "Verification removed" }); }
    catch (err) { toast({ tone: "danger", message: (err as Error).message }); }
  };
  const remove = async () => {
    if (!window.confirm(`Delete “${e.title}” from the shared Attack Lab library? This cannot be undone.`)) return;
    try { await api(`/api/attack-lab/${e.slug}`, { method: "DELETE" }); onDeleted(); toast({ tone: "success", message: "Walkthrough deleted" }); }
    catch (err) { toast({ tone: "danger", message: (err as Error).message }); }
  };

  return (
    <article className="min-w-0 space-y-4">
      <header className="rounded-md border border-line bg-surface px-4 py-3.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <SeverityBadge severity={e.severity} />
          <LabBadges e={e} />
          {e.cves.map((c) => <Badge key={c} mono tone="danger">{c}</Badge>)}
          <Badge tone="neutral"><Workflow className="mr-0.5 inline size-3 align-[-2px]" />{e.archetype_label}</Badge>
        </div>
        <h2 className="mt-2 text-h2 font-semibold">{e.title}</h2>
        <p className="mt-1 text-body-sm text-fg-strong">{e.summary}</p>
        <div className="mt-1 flex flex-wrap gap-1">{e.sectors.map((x) => <Badge key={x}>{SECTOR_LABEL[x] ?? x}</Badge>)}</div>
        {e.generation && (
          <p className="mt-2 text-caption text-fg-muted">
            Built {e.generation.created_at ? relative(e.generation.created_at) : ""} from “{e.generation.query}”
            {e.generation.mode === "template" ? " using the offline archetype and the facts ThreatLens holds (KEV, NVD, feeds, research)." : " with AI synthesis over the gathered sources."}
            {e.generation.note && ` ${e.generation.note}.`} Review before relying on it.
          </p>
        )}
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button variant={e.radar_threat_id ? "secondary" : "primary"} icon={<Radar />} onClick={toRadar} loading={busy}>
            {e.radar_threat_id ? "Open in Threat Radar" : "Operationalize in Threat Radar"}
          </Button>
          {canCurate && e.origin === "generated" && (
            <>
              <Button icon={<BadgeCheck />} onClick={() => verify(!e.verified)}>{e.verified ? "Unverify" : "Verify for library"}</Button>
              <Button icon={<Trash2 />} variant="danger" onClick={remove}>Delete</Button>
            </>
          )}
          {e.references.slice(0, 4).map((r) => (
            <a key={r.url} href={r.url} target="_blank" rel="noreferrer noopener" className="inline-flex max-w-[260px] items-center gap-1 text-caption text-accent-text hover:underline">
              <span className="truncate">{r.title}</span><ExternalLink className="size-3 shrink-0" />
            </a>
          ))}
        </div>
      </header>

      <section aria-label="Attack cycle" className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="text-h4 font-semibold">Attack cycle</h3>
          <span className="text-caption text-fg-muted">Click a numbered step, or play the attack.</span>
          <div className="ml-auto flex items-center gap-1">
            <Button size="sm" icon={<ChevronLeft />} aria-label="Previous stage" onClick={() => { setPlaying(false); setStageNo((n) => Math.max(1, n - 1)); }} disabled={stageNo === 1} />
            <Button size="sm" variant={playing ? "secondary" : "primary"} icon={playing ? <Pause /> : <Play />}
              onClick={() => { if (!playing) setStageNo(1); setPlaying(!playing); }}>
              {playing ? "Pause" : "Auto-Play Attack Flow"}
            </Button>
            <Button size="sm" icon={<ChevronRight />} aria-label="Next stage" onClick={() => { setPlaying(false); setStageNo((n) => Math.min(5, n + 1)); }} disabled={stageNo === 5} />
          </div>
        </div>
        <AttackCycleDiagram diagram={e.diagram} stage={stageNo} playing={playing} onSelect={(n) => { setPlaying(false); setStageNo(n); }} />
        <ol className="grid grid-cols-5 gap-1" aria-label="Stages">
          {e.stages.map((st, i) => (
            <li key={st.stage}>
              <button type="button" onClick={() => { setPlaying(false); setStageNo(i + 1); }} aria-current={stageNo === i + 1 ? "step" : undefined}
                className={clsx("h-1.5 w-full rounded-full transition-colors", i + 1 <= stageNo ? "bg-accent" : "bg-subtle")} title={st.label} />
              <span className={clsx("mt-1 block truncate text-center text-[11px]", stageNo === i + 1 ? "font-semibold text-fg" : "text-fg-muted")}>{i + 1}. {st.label}</span>
            </li>
          ))}
        </ol>
      </section>

      <div className="flex flex-wrap items-center gap-1.5" aria-live="polite">
        <span className="text-h4 font-semibold">Stage {stageNo}: {s.label}</span>
        {s.techniques.map((t) => <AttackChip key={t.id} id={t.id} name={t.name} />)}
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <section className="min-w-0 rounded-md border border-line bg-surface p-4" aria-label="What happens">
          <h4 className="mb-2 flex items-center gap-1.5 text-h4 font-semibold"><BookOpenText className="size-4 text-accent-text" />What happens &amp; why defences miss it</h4>
          <p className="mb-2 text-body-sm italic text-fg-strong">{s.concept.analogy}</p>
          <ul className="list-disc space-y-1 pl-4 text-body-sm">{s.concept.points.map((p) => <li key={p}>{p}</li>)}</ul>
          <div className="mt-3 rounded-sm border border-warning-line bg-warning-soft px-3 py-2 text-body-sm">
            <div className="mb-0.5 flex items-center gap-1.5 text-caption font-bold text-warning"><TriangleAlert className="size-3.5" />Defender blind spot</div>
            {s.concept.blind_spot}
          </div>
          {s.concept.prime_sectors.length > 0 && (
            <div className="mt-3 flex flex-wrap items-center gap-1 text-caption text-fg-muted">Prime targets: {s.concept.prime_sectors.map((x) => <Badge key={x}>{SECTOR_LABEL[x] ?? x}</Badge>)}</div>
          )}
        </section>

        <section className="min-w-0 space-y-3 rounded-md border border-line bg-surface p-4" aria-label="What the analyst sees">
          <h4 className="flex items-center gap-1.5 text-h4 font-semibold"><Eye className="size-4 text-accent-text" />What the analyst actually sees</h4>
          {s.visual.map((m, i) => <Mockup key={i} m={m} />)}
          {s.telemetry.length > 0 && (
            <details className="rounded-sm border border-line">
              <summary className="flex cursor-pointer items-center gap-1.5 px-3 py-1.5 text-caption font-semibold"><Terminal className="size-3.5" />Raw telemetry ({s.telemetry.length})</summary>
              <ul className="divide-y divide-[var(--border-subtle)] bg-code">
                {s.telemetry.map((t, i) => (
                  <li key={i} className="flex items-start gap-2 px-3 py-1.5">
                    <Badge tone="info">{t.source}{t.event_id ? ` ${t.event_id}` : ""}</Badge>
                    <code className="min-w-0 flex-1 font-mono text-mono-sm break-all whitespace-pre-wrap">{t.line}</code>
                    <CopyButton iconOnly text={t.line} label="Copy log line" />
                  </li>
                ))}
              </ul>
            </details>
          )}
        </section>

        <section className="min-w-0 rounded-md border border-line bg-surface p-4" aria-label="Impact">
          <h4 className="mb-2 flex items-center gap-1.5 text-h4 font-semibold"><ShieldAlert className="size-4 text-danger" />What the attacker gains here</h4>
          <div className="grid grid-cols-[1fr_auto_1fr] items-stretch gap-2 text-body-sm">
            <div className="rounded-sm border border-line bg-subtle p-2"><div className="text-[11px] font-bold text-fg-muted uppercase">Before</div>{s.impact.before}</div>
            <ArrowRight className="size-4 self-center text-danger" />
            <div className="rounded-sm border border-danger-line bg-danger-soft p-2"><div className="text-[11px] font-bold text-danger uppercase">After</div>{s.impact.after}</div>
          </div>
          {s.impact.gains.length > 0 && (
            <ul className="mt-3 space-y-1 text-body-sm">{s.impact.gains.map((g) => <li key={g} className="flex gap-1.5"><span className="text-danger">▸</span>{g}</li>)}</ul>
          )}
          {s.impact.business && <p className="mt-3 rounded-sm bg-subtle px-3 py-2 text-body-sm"><span className="font-semibold">Business impact: </span>{s.impact.business}</p>}
          <div className="mt-3 text-caption text-fg-muted">Hunt for: {s.hunt_hints.join(" · ")}</div>
          <Button className="mt-3 w-full" variant="primary" icon={<Crosshair />} onClick={toRadar} loading={busy}>Hunt this stage in Threat Radar</Button>
        </section>
      </div>

      {e.hunt_queries.length > 0 && (
        <section className="rounded-md border border-line bg-surface p-4" aria-label="Hunt queries">
          <h3 className="mb-1 text-h4 font-semibold">Hunt queries for the whole chain</h3>
          <p className="mb-3 text-caption text-fg-muted">
            Placeholders such as <code className="font-mono">{"{src:edr_process}"}</code> become each client&apos;s index (or <code className="font-mono">index=&lt;your_edr_index&gt;</code>) in Threat Radar.
            {e.radar_threat_id && <> <Link className="text-accent-text hover:underline" href={wsHref(`/radar?item=${e.radar_threat_id}`)}>See them per client</Link>.</>}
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
