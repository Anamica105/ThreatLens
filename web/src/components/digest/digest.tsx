"use client";

import clsx from "clsx";
import { ChevronDown, ExternalLink, FileCheck2, FlaskConical, Landmark, Layers, Loader2, MoonStar, Play, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { useWsHref } from "../providers";
import { Badge, Pill } from "../ui/badges";
import { ButtonLink } from "../ui/button";
import { relative, utc } from "@/lib/format";
import type { BriefingSummary, DigestCluster } from "@/lib/digest";

/* ------------------------------------------------------------------------------------------------------------------
 * Morning briefing banner
 * ---------------------------------------------------------------------------------------------------------------- */

export function BriefingBanner({ b, ingestAt }: { b: BriefingSummary; ingestAt?: string }) {
  const wsHref = useWsHref();
  const parts: React.ReactNode[] = [
    <span key="a"><strong className="tabular">{b.articles}</strong> blog article{b.articles === 1 ? "" : "s"} clustered into <strong className="tabular">{b.clusters}</strong> unique threat{b.clusters === 1 ? "" : "s"}</span>,
    <span key="r">
      <strong className="tabular">{b.auto_researched}</strong> high-priority threat{b.auto_researched === 1 ? "" : "s"} auto-researched overnight
      {b.auto_research_ids.length > 0 && (
        <> (<span className="font-mono text-mono-sm">{b.auto_research_ids.slice(0, 3).map((id, i) => (
          <span key={id}>{i > 0 && ", "}<Link className="text-accent-text hover:underline" href={wsHref(`/research/${id}`)}>{id}</Link></span>
        ))}</span>)</>
      )}
    </span>,
    ...b.impacts.slice(0, 3).map((i) => (
      <span key={i.workspace_id}><strong className="tabular">{i.threats}</strong> impact{i.threats === 1 ? "s" : ""} {i.name}</span>
    )),
  ];
  return (
    <section aria-label="Morning briefing" className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-line bg-accent-soft px-4 py-3 text-body-sm text-fg-strong">
      <span className="inline-flex items-center gap-1.5 font-semibold text-accent-text"><MoonStar className="size-4" />Last {b.hours}h:</span>
      {parts.map((p, i) => <span key={i} className="flex items-center gap-3">{i > 0 && <span aria-hidden className="text-fg-faint">·</span>}{p}</span>)}
      {ingestAt && <span className="ml-auto text-caption text-fg-muted">Feeds pulled {relative(ingestAt)}</span>}
    </section>
  );
}

/* ------------------------------------------------------------------------------------------------------------------
 * Cluster card
 * ---------------------------------------------------------------------------------------------------------------- */

export function ClusterCard({ c, rank, defaultOpen = false }: { c: DigestCluster; rank: number; defaultOpen?: boolean }) {
  const wsHref = useWsHref();
  const [open, setOpen] = useState(defaultOpen);
  const ar = c.auto_research;
  const ready = ar && (ar.status === "in_review" || ar.status === "published");
  const startHref = (() => {
    const p = new URLSearchParams([["from", "digest"], ["seed", seedText(c)]]);
    c.sources.forEach((s) => p.append("url", s.url));
    c.impacts.forEach((i) => p.append("targets", i.workspace_id));
    return wsHref(`/research/new?${p.toString()}`);
  })();
  return (
    <article className="min-w-0 rounded-md border border-line bg-surface" aria-labelledby={`${c.id}-t`}>
      <div className="flex flex-wrap items-start gap-x-4 gap-y-2 px-4 pt-3.5">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-caption font-semibold text-fg-muted tabular">#{rank}</span>
            <Pill tone={c.source_count > 1 ? "accent" : "muted"} icon={<Layers />}>Covered by {c.source_count} source{c.source_count === 1 ? "" : "s"}</Pill>
            {c.kev && <Badge tone="danger">CISA KEV</Badge>}
            {c.government.filter((g) => g !== "CISA KEV").map((g) => (
              <Badge key={g} tone="info"><Landmark className="mr-0.5 inline size-3 align-[-2px]" />{g}</Badge>
            ))}
            {c.independent_vendors > 1 && <span className="text-caption text-fg-muted">{c.independent_vendors} independent publishers</span>}
          </div>
          <h2 id={`${c.id}-t`} className="mt-1.5 text-h3 font-semibold">{c.title}</h2>
        </div>
        <div className="shrink-0 text-right text-caption text-fg-muted">
          <div>First seen {relative(c.first_seen)}</div>
          {c.newest !== c.first_seen && <div>Latest {relative(c.newest)}</div>}
        </div>
      </div>

      <div className="space-y-2.5 px-4 pt-2 pb-3.5">
        <p className="text-body-sm text-fg-strong">{c.summary}</p>
        {(c.cves.length > 0 || c.actors.length > 0 || c.malware.length > 0) && (
          <div className="flex flex-wrap items-center gap-1">
            {c.cves.map((x) => <Badge key={x} mono tone="danger">{x}</Badge>)}
            {c.actors.map((x) => <Link key={x} href={wsHref(`/actors/${encodeURIComponent(x.toLowerCase().replace(/[^a-z0-9]+/g, "-"))}`)} title="Open dossier"><Badge tone="critical">{x}</Badge></Link>)}
            {c.malware.map((x) => <Link key={x} href={wsHref(`/actors/${encodeURIComponent(x.toLowerCase().replace(/[^a-z0-9]+/g, "-"))}`)} title="Open dossier"><Badge tone="warning">{x}</Badge></Link>)}
          </div>
        )}
        {c.impacts.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 text-caption">
            <ShieldAlert className="size-3.5 text-danger" />
            <span className="font-semibold text-fg-muted">Client tech match:</span>
            {c.impacts.map((i) => (
              <span key={i.workspace_id} className="inline-flex items-center gap-1 rounded-sm bg-subtle px-1.5 py-0.5"
                title={i.matched.map((m) => m.name).join(", ")}>
                <span className="size-2 rounded-[2px]" style={{ background: i.color }} />{i.name}
                <span className="font-mono text-fg-muted">{i.matched.map((m) => m.tag).join(", ")}</span>
              </span>
            ))}
          </div>
        )}
        {c.grouped_by.length > 0 && <p className="text-caption text-fg-muted">Grouped by {c.grouped_by.join("; ")} · ranked for {c.why.join(", ")}</p>}
      </div>

      <div className="flex flex-wrap items-center gap-2 border-t border-line px-4 py-2.5">
        <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} aria-controls={`${c.id}-src`}
          className="inline-flex h-8 items-center gap-1.5 rounded-sm px-2 text-[13px] font-semibold text-fg-muted hover:bg-subtle hover:text-fg">
          <ChevronDown className={clsx("size-4 transition-transform", open && "rotate-180")} />Sources ({c.source_count})
        </button>
        <div className="flex-1" />
        <ButtonLink href={wsHref(`/attack-lab?study=${encodeURIComponent(c.cves[0] ?? c.title)}`)} icon={<FlaskConical />}>Send to Attack Lab</ButtonLink>
        {ready ? (
          <ButtonLink href={wsHref(`/research/${ar.research_id}`)} icon={<FileCheck2 />}
            className="!border-transparent !bg-[var(--success)] !text-white hover:!opacity-90">
            Draft Ready · Open Research <span className="font-normal opacity-90">· {ar.iocs} IoC{ar.iocs === 1 ? "" : "s"} · {ar.hunts} hunt{ar.hunts === 1 ? "" : "s"}</span>
          </ButtonLink>
        ) : ar ? (
          <ButtonLink href={wsHref(`/research/${ar.research_id}`)} icon={ar.status === "running" ? <Loader2 className="animate-spin" /> : <MoonStar />}>
            {ar.status === "running" ? "Auto-research running" : `Auto-research ${ar.status.replace("_", " ")}`}
          </ButtonLink>
        ) : (
          <ButtonLink href={startHref} variant="primary" icon={<Play />}>Start research</ButtonLink>
        )}
      </div>

      {open && (
        <ol id={`${c.id}-src`} className="divide-y divide-[var(--border-subtle)] border-t border-line">
          {c.sources.map((s) => (
            <li key={s.url} className="flex items-start gap-3 px-4 py-2">
              <span className="mt-0.5 w-7 shrink-0 font-mono text-mono-sm text-fg-muted">{s.id}</span>
              <div className="min-w-0 flex-1">
                <a href={s.url} target="_blank" rel="noreferrer noopener" className="inline-flex max-w-full items-center gap-1 text-[14px] font-semibold hover:underline">
                  <span className="truncate">{s.title}</span><ExternalLink className="size-3.5 shrink-0 text-fg-muted" />
                </a>
                <div className="text-caption text-fg-muted">
                  {s.publisher}{s.government && " · government"} · reliability {s.reliability} · {utc(s.published)}
                </div>
              </div>
            </li>
          ))}
        </ol>
      )}
    </article>
  );
}

/** Compact row for the workbench list rail. */
export function ClusterRow({ c, rank }: { c: DigestCluster; rank: number }) {
  return (
    <span className="block min-w-0">
      <span className="flex items-center gap-1.5">
        <span className="text-caption font-semibold text-fg-muted tabular">#{rank}</span>
        <Pill tone={c.source_count > 1 ? "accent" : "muted"} icon={<Layers />}>{c.source_count}</Pill>
        {c.kev && <Badge tone="danger">KEV</Badge>}
        {c.government.some((g) => g !== "CISA KEV") && <Badge tone="info"><Landmark className="mr-0.5 inline size-3 align-[-2px]" />Gov</Badge>}
        {c.auto_research && <Badge tone={c.auto_research.status === "in_review" || c.auto_research.status === "published" ? "success" : "accent"}>Draft ready</Badge>}
        <span className="ml-auto shrink-0 text-caption text-fg-muted">{relative(c.newest)}</span>
      </span>
      <span className="mt-1 line-clamp-2 block text-[14px] font-semibold text-fg">{c.title}</span>
      {(c.cves.length > 0 || c.impacts.length > 0) && (
        <span className="mt-1 flex flex-wrap items-center gap-1 text-caption text-fg-muted">
          {c.cves.slice(0, 2).map((x) => <span key={x} className="font-mono">{x}</span>)}
          {c.impacts.map((i) => <span key={i.workspace_id} className="inline-flex items-center gap-1"><span className="size-2 rounded-[2px]" style={{ background: i.color }} />{i.name}</span>)}
        </span>
      )}
    </span>
  );
}

/** Seed text for Research → New: headline, entities and one line per source (the URLs travel separately as seed URLs). */
function seedText(c: DigestCluster): string {
  const lines = [c.title];
  const ents = [...c.cves, ...c.actors, ...c.malware];
  if (ents.length) lines.push(`Entities: ${ents.join(", ")}`);
  c.sources.slice(0, 12).forEach((s) => lines.push(`- ${s.publisher}: ${s.title}`));
  return lines.join("\n");
}
