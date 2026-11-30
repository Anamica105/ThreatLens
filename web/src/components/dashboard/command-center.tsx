"use client";

import clsx from "clsx";
import {
  ArrowRight, BookOpenCheck, ClipboardCheck, Crosshair, Flame, FlaskConical, Newspaper, Radar as RadarIcon, ShieldCheck, Skull, Zap,
} from "lucide-react";
import Link from "next/link";
import { useMemo } from "react";
import { useWsHref } from "@/components/providers";
import { Badge, Pill, SeverityBadge } from "@/components/ui/badges";
import { ButtonLink } from "@/components/ui/button";
import { Tooltip } from "@/components/ui/overlay";
import { relative } from "@/lib/format";
import { DIALECTS, type DialectId } from "@/lib/dialects";
import { CODE_META, type ReliabilityCode } from "@/lib/sources";
import type { Severity } from "@/lib/types";

// ---------------------------------------------------------------- payload (api/app/command_center.py)

type Basis = "client" | "sector" | "global";
export interface CommandCenter {
  generated_at: string;
  scope: { ws: string | null; sectors: string[]; label: string; client: string | null; research_runs: number; basis: "client" | "blended" | "global" };
  pulse: {
    sector_threats: { count: number; exploited_total: number; kev: number; zero_day: number; sector_label: string; spark: number[] };
    digest: { clusters: number; articles: number; verified: number; multi_source: number; window_hours: number; last_pull: string | null;
      top: { id: string; title: string; score: number; source_count: number; kev: boolean }[]; spark: number[] };
    queue: { pending_hunts: number; in_review: number; drafts: number; suspicious: number; spark: number[] };
    arsenal: { active_iocs: number; iocs_total: number; library_queries: number; stage_detections: number; dialects: number; compiled_rules: number; spark: number[] };
  };
  threats: { id: string; title: string; severity: Severity; cves: string[]; kev: boolean; zero_day: boolean; exploited: boolean; kev_due: string | null;
    sector_score: number; sector_band: string; sector_label: string | null; exposed_clients: string[]; hunt: string;
    epss: { epss: number; percentile: number; cve: string } | null }[];
  heatmap: { id: string; name: string; techniques: { id: string; name: string; research: number; attack_lab: number; queries: number; score: number }[] }[];
  featured: { slug: string; title: string; summary: string; severity: Severity; cves: string[]; origin: string; status: string;
    stages: { stage: string; label: string; detections: number; techniques: string[] }[] } | null;
  adversaries: {
    actors: { name: string; kind: string | null; aliases: string[]; research_count: number; basis: Basis; ttps: string[]; sector?: string }[];
    malware: { name: string; type?: string; research_count: number; basis: Basis }[];
  };
  readiness: { tools: { id: DialectId; count: number }[]; other_tools: number; library_by_platform: Record<string, number>;
    trust: { code: ReliabilityCode; count: number }[]; trust_basis: Basis };
}

// ---------------------------------------------------------------- primitives

export function Sparkline({ data, color = "var(--accent)", className }: { data: number[]; color?: string; className?: string }) {
  const w = 96, h = 28, max = Math.max(1, ...data);
  const pts = data.map((v, i) => `${(i / Math.max(1, data.length - 1)) * w},${h - 2 - (v / max) * (h - 4)}`).join(" ");
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className={clsx("h-7 w-24", className)} aria-hidden preserveAspectRatio="none">
      <polygon points={`0,${h} ${pts} ${w},${h}`} fill={color} opacity={0.12} />
      <polyline points={pts} fill="none" stroke={color} strokeWidth={1.75} strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
    </svg>
  );
}

function BasisTag({ basis }: { basis: Basis | "blended" }) {
  if (basis === "client") return null;
  const label = { sector: "Sector intel", global: "Global library", blended: "Client + sector intel" }[basis];
  return <span className="rounded-full border border-line px-1.5 py-px text-[10px] font-semibold tracking-wide text-fg-muted uppercase">{label}</span>;
}

/** Card with a top accent bar (status colour) and a header. */
export function OpsCard({ title, icon, accent = "var(--accent)", actions, children, className, basis }: {
  title: React.ReactNode; icon?: React.ReactNode; accent?: string; actions?: React.ReactNode; children: React.ReactNode; className?: string; basis?: Basis | "blended";
}) {
  return (
    <section className={clsx("relative min-w-0 overflow-hidden rounded-md border border-line bg-surface", className)}>
      <span className="absolute inset-x-0 top-0 h-[3px]" style={{ background: accent }} aria-hidden />
      <header className="flex items-center gap-2 px-4 pt-4 pb-2">
        <span className="flex items-center gap-2 text-h4 font-semibold [&_svg]:size-4 [&_svg]:text-fg-muted">{icon}{title}</span>
        {basis && <BasisTag basis={basis} />}
        <span className="ml-auto">{actions}</span>
      </header>
      <div className="px-4 pb-4">{children}</div>
    </section>
  );
}

// ---------------------------------------------------------------- pulse strip

function PulseCard({ href, icon, label, value, sub, spark, accent, children }: {
  href: string; icon: React.ReactNode; label: string; value: React.ReactNode; sub: React.ReactNode; spark: number[]; accent: string; children?: React.ReactNode;
}) {
  return (
    <Link href={href} className="group relative block min-w-0 overflow-hidden rounded-md border border-line bg-surface p-4 transition-colors hover:border-line-hover hover:bg-subtle focus-visible:outline-2 focus-visible:outline-[var(--focus-ring)]">
      <span className="absolute inset-x-0 top-0 h-[3px]" style={{ background: accent }} aria-hidden />
      <div className="flex items-center gap-2 text-caption font-semibold tracking-wide text-fg-muted uppercase [&_svg]:size-3.5">{icon}{label}
        <ArrowRight className="ml-auto opacity-0 transition-opacity group-hover:opacity-100" /></div>
      <div className="mt-2 flex items-end justify-between gap-2">
        <div className="min-w-0">
          <div className="text-[28px] leading-8 font-bold tabular-nums">{value}</div>
          <div className="mt-0.5 text-body-sm text-fg-muted">{sub}</div>
        </div>
        <Sparkline data={spark} color={accent} className="shrink-0" />
      </div>
      {children && <div className="mt-3 flex flex-wrap gap-1.5">{children}</div>}
    </Link>
  );
}

export function PulseStrip({ c }: { c: CommandCenter }) {
  const wsHref = useWsHref();
  const { sector_threats: st, digest: dg, queue: q, arsenal: ar } = c.pulse;
  const crit = st.count > 0 ? "var(--sev-critical)" : "var(--success)";
  return (
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4" aria-label="Morning operations pulse">
      <PulseCard href={wsHref("/radar?exploitation=any&exposure=exposed")} icon={<RadarIcon />} label="Active sector threats" accent={crit}
        value={st.count} sub={<>High-relevance threats for <span className="font-semibold text-fg">{st.sector_label}</span></>} spark={st.spark}>
        {st.kev > 0 && <Pill tone="danger" icon={<Flame />}>{st.kev} CISA KEV</Pill>}
        {st.zero_day > 0 && <Pill tone="critical">{st.zero_day} zero-day</Pill>}
        <Pill tone="muted">{st.exploited_total} exploited overall</Pill>
      </PulseCard>
      <PulseCard href={wsHref("/digest")} icon={<Newspaper />} label={`Digest · last ${dg.window_hours} h`} accent="var(--info)"
        value={dg.clusters} sub={<>unique threat{dg.clusters === 1 ? "" : "s"} from {dg.articles} article{dg.articles === 1 ? "" : "s"}</>} spark={dg.spark}>
        <Pill tone="info">{dg.verified} Tier-1 verified</Pill>
        {dg.multi_source > 0 && <Pill tone="muted">{dg.multi_source} multi-source</Pill>}
        {dg.last_pull && <span className="self-center text-caption text-fg-faint">pulled {relative(dg.last_pull)}</span>}
      </PulseCard>
      <PulseCard href={wsHref("/research?result=pending")} icon={<ClipboardCheck />} label="Hunts & review queue"
        accent={q.suspicious ? "var(--warning)" : "var(--accent)"} value={q.pending_hunts + q.in_review + q.suspicious}
        sub="items waiting on an analyst" spark={q.spark}>
        <QueueBadge href={wsHref("/research?result=pending")} tone="info" n={q.pending_hunts} label="pending hunts" />
        <QueueBadge href={wsHref("/research?status=in_review")} tone="accent" n={q.in_review} label="in review" />
        <QueueBadge href={wsHref("/research?result=suspicious")} tone="warning" n={q.suspicious} label="suspicious" />
      </PulseCard>
      <PulseCard href={wsHref("/library/queries")} icon={<ShieldCheck />} label="Detection & IoC arsenal" accent="var(--success)"
        value={ar.compiled_rules.toLocaleString()} sub={<>rules across {ar.dialects} tools · {ar.active_iocs} active IoCs</>} spark={ar.spark}>
        <Pill tone="muted">{ar.library_queries} library queries</Pill>
        <Pill tone="muted">{ar.stage_detections} stage detections</Pill>
      </PulseCard>
    </div>
  );
}

/** A badge inside a card link: navigates on its own (stops the card's link). */
function QueueBadge({ href, n, label, tone }: { href: string; n: number; label: string; tone: "info" | "accent" | "warning" }) {
  return (
    <span role="link" tabIndex={0} onClick={(e) => { e.preventDefault(); e.stopPropagation(); window.location.assign(href); }}
      onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); e.stopPropagation(); window.location.assign(href); } }}
      className="cursor-pointer rounded-full hover:opacity-80"><Pill tone={n ? tone : "muted"}>{n} {label}</Pill></span>
  );
}

// ---------------------------------------------------------------- left column

export function TopThreats({ c }: { c: CommandCenter }) {
  const wsHref = useWsHref();
  const who = c.scope.client ? `${c.scope.client} · ${c.scope.label}` : c.scope.label;
  return (
    <OpsCard title={<>Top active threats <span className="font-normal text-fg-muted">for {who}</span></>} icon={<RadarIcon />} accent="var(--sev-critical)"
      actions={<Link href={wsHref("/radar")} className="text-caption font-semibold text-accent-text hover:underline">Threat Radar →</Link>}>
      <ul className="divide-y divide-line">
        {c.threats.map((t) => (
          <li key={t.id} className="grid gap-x-3 gap-y-2 py-3 first:pt-1 md:grid-cols-[minmax(0,1fr)_140px_auto] md:items-center">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-1.5">
                <SeverityBadge severity={t.severity} />
                {t.kev && <Pill tone="danger" icon={<Flame />}>CISA KEV</Pill>}
                {t.zero_day && <Pill tone="critical">Zero-day</Pill>}
                {t.epss && <Pill tone={t.epss.epss >= 0.5 ? "danger" : t.epss.epss >= 0.1 ? "warning" : "muted"}>EPSS {(t.epss.epss * 100).toFixed(1)}%</Pill>}
              </div>
              <Link href={wsHref(`/radar?item=${t.id}`)} className="mt-1 line-clamp-1 block text-[14px] font-semibold hover:text-accent-text">{t.title}</Link>
              <div className="text-caption text-fg-muted">
                <span className="font-mono">{t.cves.join(", ") || "no CVE"}</span>
                {t.exposed_clients.length > 0 && <span className="text-danger"> · runs at {t.exposed_clients.join(", ")}</span>}
                {t.kev_due && <span> · KEV due {t.kev_due}</span>}
              </div>
            </div>
            <div aria-label={`Sector relevance ${t.sector_score}%`}>
              <div className="flex justify-between text-caption text-fg-muted"><span>Sector relevance</span><span className="font-semibold text-fg tabular-nums">{t.sector_score}%</span></div>
              <div className="mt-1 h-1.5 overflow-hidden rounded-full bg-subtle">
                <div className="h-full rounded-full" style={{ width: `${Math.max(3, t.sector_score)}%`,
                  background: t.sector_score >= 60 ? "var(--sev-critical)" : t.sector_score >= 30 ? "var(--sev-medium)" : "var(--g-400)" }} />
              </div>
            </div>
            <div className="flex gap-1.5">
              <ButtonLink size="sm" variant="primary" icon={<Crosshair />} href={wsHref(`/radar?item=${t.id}`)}>Hunt now</ButtonLink>
              <ButtonLink size="sm" icon={<Zap />} aria-label={`Zero-Day Fast-Track ${t.title}`}
                href={wsHref(t.cves[0] ? `/zeroday?cve=${encodeURIComponent(t.cves[0])}` : `/zeroday?product=${encodeURIComponent(t.title)}&description=${encodeURIComponent(t.title)}`)}>Fast-Track</ButtonLink>
            </div>
          </li>
        ))}
        {!c.threats.length && <li className="py-3 text-body-sm text-fg-muted">No active threats on the Radar.</li>}
      </ul>
    </OpsCard>
  );
}

export function CoverageHeatmap({ c }: { c: CommandCenter }) {
  const wsHref = useWsHref();
  const max = useMemo(() => Math.max(1, ...c.heatmap.flatMap((t) => t.techniques.map((x) => x.score))), [c.heatmap]);
  const tactics = c.heatmap.filter((t) => t.techniques.length);
  const cells = tactics.reduce((a, t) => a + t.techniques.length, 0);
  const gaps = tactics.reduce((a, t) => a + t.techniques.filter((x) => !x.queries).length, 0);
  return (
    <OpsCard title="MITRE ATT&CK coverage" icon={<BookOpenCheck />} accent="var(--accent)" basis={c.scope.basis === "client" ? undefined : c.scope.basis}
      actions={<span className="text-caption text-fg-muted">{cells} techniques · {gaps} without a library query (dashed)</span>}>
      <div className="overflow-x-auto pb-1">
        <div className="grid gap-1.5" style={{ gridTemplateColumns: `repeat(${tactics.length || 1}, minmax(70px, 1fr))` }}>
          {tactics.map((t) => (
            <div key={t.id} className="min-w-0">
              <div className="mb-1 truncate text-[10px] font-semibold tracking-wide text-fg-muted uppercase" title={t.name}>{t.name}</div>
              <div className="space-y-1">
                {t.techniques.slice(0, 8).map((x) => {
                  const k = x.score / max;
                  return (
                    <Tooltip key={x.id} content={
                      <span className="block max-w-[240px] text-left">
                        <span className="font-mono font-semibold">{x.id}</span> {x.name}
                        <span className="mt-1 block text-fg-muted">{x.queries} detection quer{x.queries === 1 ? "y" : "ies"} · {x.research} research · {x.attack_lab} Attack Lab</span>
                        <span className="block text-fg-muted">{x.queries ? "Click for the detection queries" : "Coverage gap: no library query yet. Click for the research that mentions it"}</span>
                      </span>}>
                      <Link href={wsHref(x.queries ? `/library/queries?technique=${x.id}` : `/research?technique=${x.id}`)}
                        className="block truncate rounded-sm px-1 py-1 text-center font-mono text-[9.5px] font-semibold tracking-tight transition-transform hover:scale-[1.04] focus-visible:outline-2 focus-visible:outline-[var(--focus-ring)]"
                        style={{ background: `color-mix(in srgb, var(--accent) ${Math.round(12 + k * 78)}%, transparent)`,
                          color: k > 0.45 ? "white" : "var(--text-primary)", boxShadow: k > 0.7 ? "0 0 10px color-mix(in srgb, var(--accent) 55%, transparent)" : undefined,
                          outline: x.queries ? undefined : "1px dashed var(--warning)", outlineOffset: -1 }}>
                        {x.id}
                      </Link>
                    </Tooltip>
                  );
                })}
                {t.techniques.length > 8 && <div className="px-1.5 text-[10px] text-fg-faint">+{t.techniques.length - 8}</div>}
              </div>
            </div>
          ))}
        </div>
      </div>
    </OpsCard>
  );
}

// ---------------------------------------------------------------- right column

const STAGE_SHORT: Record<string, string> = { initial_access: "Initial Access", execution_evasion: "Execution", persistence_privesc: "Persistence",
  c2_lateral: "C2", impact_exfil: "Impact" };

export function FeaturedAttack({ c }: { c: CommandCenter }) {
  const wsHref = useWsHref();
  const f = c.featured;
  if (!f) return null;
  return (
    <OpsCard title="Featured emerging attack" icon={<FlaskConical />} accent="var(--sev-high)">
      <div className="flex flex-wrap items-center gap-1.5">
        <SeverityBadge severity={f.severity} />
        {f.cves.slice(0, 2).map((cv) => <Badge key={cv} mono tone="neutral">{cv}</Badge>)}
        <Badge tone="muted">{f.origin === "generated" ? "Generated" : "Curated"}</Badge>
      </div>
      <h3 className="mt-2 text-[15px] leading-5 font-semibold">{f.title}</h3>
      <p className="mt-1 line-clamp-2 text-body-sm text-fg-muted">{f.summary}</p>
      <ol className="mt-3 grid grid-cols-5 gap-1" aria-label="Attack stages">
        {f.stages.map((s, i) => (
          <li key={s.stage} className="relative min-w-0">
            <div className="flex items-center">
              <span className="grid size-6 shrink-0 place-items-center rounded-full text-[11px] font-bold text-white" style={{ background: `color-mix(in srgb, var(--sev-critical) ${45 + i * 13}%, var(--accent))` }}>{i + 1}</span>
              {i < f.stages.length - 1 && <span className="mx-0.5 h-px flex-1 bg-[var(--border-default)]" />}
            </div>
            <div className="mt-1 truncate text-[11px] font-semibold" title={s.label}>{STAGE_SHORT[s.stage] ?? s.label}</div>
            <div className="text-[10px] text-fg-muted">{s.detections ? `${s.detections} detection${s.detections > 1 ? "s" : ""}` : "notes only"}</div>
          </li>
        ))}
      </ol>
      <ButtonLink className="mt-3 w-full" icon={<ArrowRight />} href={wsHref(`/attack-lab?item=${f.slug}`)}>Open visual walkthrough</ButtonLink>
    </OpsCard>
  );
}

const KIND: Record<string, { label: string; tone: "danger" | "warning" | "critical" | "info" }> = {
  apt: { label: "APT", tone: "critical" }, ecrime: { label: "eCrime", tone: "warning" }, ransomware: { label: "Ransomware", tone: "danger" },
  hacktivist: { label: "Hacktivist", tone: "info" },
};

export function Adversaries({ c }: { c: CommandCenter }) {
  const wsHref = useWsHref();
  const { actors, malware } = c.adversaries;
  const basis = actors.some((a) => a.basis === "client") ? (actors.some((a) => a.basis === "sector") ? "blended" : "client") : "sector";
  return (
    <OpsCard title={<>Actors & malware <span className="font-normal text-fg-muted">targeting {c.scope.label}</span></>} icon={<Skull />} accent="var(--sev-critical)"
      basis={basis === "client" ? undefined : basis}>
      <ul className="space-y-2">
        {actors.map((a) => (
          <li key={a.name} className="flex items-start gap-2">
            <span className="mt-0.5 grid size-7 shrink-0 place-items-center rounded-full bg-danger-soft text-[11px] font-bold text-danger">{a.name.slice(0, 2).toUpperCase()}</span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <Link href={wsHref(`/actors/${encodeURIComponent(a.name)}`)} className="text-[14px] font-semibold hover:text-accent-text">{a.name}</Link>
                {a.kind && KIND[a.kind] && <Badge tone={KIND[a.kind].tone}>{KIND[a.kind].label}</Badge>}
                {a.research_count > 0 ? <span className="text-caption text-fg-muted">in {a.research_count} research</span>
                  : <span className="text-caption text-fg-faint">sector profile</span>}
              </div>
              <div className="mt-0.5 flex flex-wrap gap-1">
                {a.ttps.map((t) => <Link key={t} href={wsHref(`/library/queries?technique=${t}`)}><Badge mono tone="accent">{t}</Badge></Link>)}
                {!a.ttps.length && a.aliases.length > 0 && <span className="text-caption text-fg-muted">aka {a.aliases.join(", ")}</span>}
              </div>
            </div>
          </li>
        ))}
      </ul>
      {malware.length > 0 && (
        <div className="mt-3 border-t border-line pt-3">
          <div className="mb-1.5 text-caption font-semibold tracking-wide text-fg-muted uppercase">Malware & tools</div>
          <div className="flex flex-wrap gap-1.5">
            {malware.map((m) => <Link key={m.name} href={wsHref(`/actors/${encodeURIComponent(m.name)}`)}>
              <Badge tone={m.basis === "client" ? "warning" : "neutral"}>{m.name}{m.research_count ? ` · ${m.research_count}` : ""}</Badge></Link>)}
          </div>
        </div>
      )}
    </OpsCard>
  );
}

const TRUST_COLOR: Record<string, string> = { A1: "var(--success)", A2: "color-mix(in srgb, var(--success) 60%, var(--info))", B2: "var(--info)", C3: "var(--g-400)", D4: "var(--warning)" };

export function Readiness({ c }: { c: CommandCenter }) {
  const wsHref = useWsHref();
  const r = c.readiness;
  const max = Math.max(1, ...r.tools.map((t) => t.count));
  const total = r.trust.reduce((a, t) => a + t.count, 0);
  let acc = 0;
  const R = 34, C = 2 * Math.PI * R;
  return (
    <OpsCard title="Detection readiness & source trust" icon={<ShieldCheck />} accent="var(--success)">
      <div className="grid gap-4 sm:grid-cols-[minmax(0,1fr)_auto]">
        <div>
          <div className="mb-1.5 text-caption font-semibold tracking-wide text-fg-muted uppercase">Queries by tool</div>
          <ul className="space-y-1.5">
            {r.tools.map((t) => (
              <li key={t.id}>
                <Link href={wsHref(`/library/queries?platform=${t.id}`)} className="group grid grid-cols-[112px_minmax(0,1fr)_32px] items-center gap-2 text-caption">
                  <span className="truncate group-hover:text-accent-text" title={DIALECTS[t.id].label}>{t.id === "s1ql" ? "SentinelOne 2.0" : DIALECTS[t.id].label.replace(/ \(.*\)| KQL| SPL/g, "")}</span>
                  <span className="h-2 overflow-hidden rounded-full bg-subtle"><span className="block h-full rounded-full bg-accent transition-all group-hover:opacity-80" style={{ width: `${(t.count / max) * 100}%` }} /></span>
                  <span className="text-right font-semibold tabular-nums">{t.count}</span>
                </Link>
              </li>
            ))}
          </ul>
          {r.other_tools > 0 && <p className="mt-1.5 text-caption text-fg-faint">+{r.other_tools} more across Defender XDR, EQL, ES|QL, XQL, YARA-L and Sumo Logic</p>}
        </div>
        <div className="flex flex-col items-center">
          <div className="mb-1.5 self-start text-caption font-semibold tracking-wide text-fg-muted uppercase sm:self-center">Source trust</div>
          <svg viewBox="0 0 88 88" className="size-24" role="img" aria-label={r.trust.map((t) => `${t.code} ${t.count}`).join(", ")}>
            <circle cx="44" cy="44" r={R} fill="none" stroke="var(--bg-subtle)" strokeWidth="12" />
            {total > 0 && r.trust.filter((t) => t.count).map((t) => {
              const len = (t.count / total) * C;
              const el = <circle key={t.code} cx="44" cy="44" r={R} fill="none" stroke={TRUST_COLOR[t.code]} strokeWidth="12"
                strokeDasharray={`${len} ${C - len}`} strokeDashoffset={-acc} transform="rotate(-90 44 44)" />;
              acc += len;
              return el;
            })}
            <text x="44" y="42" textAnchor="middle" className="fill-[var(--text-primary)] text-[15px] font-bold">{total}</text>
            <text x="44" y="56" textAnchor="middle" className="fill-[var(--text-secondary)] text-[8px]">sources</text>
          </svg>
          <ul className="mt-2 space-y-0.5 text-caption">
            {r.trust.filter((t) => t.count).map((t) => (
              <li key={t.code} className="flex items-center gap-1.5"><span className="size-2 rounded-full" style={{ background: TRUST_COLOR[t.code] }} />
                <span className="font-mono font-semibold">{t.code}</span><span className="text-fg-muted">{CODE_META[t.code]?.label}</span>
                <span className="ml-auto pl-2 font-semibold tabular-nums">{t.count}</span></li>
            ))}
            {!total && <li className="text-fg-muted">No rated sources yet</li>}
          </ul>
        </div>
      </div>
    </OpsCard>
  );
}
