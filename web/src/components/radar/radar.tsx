"use client";

import clsx from "clsx";
import {
  ChevronRight, CircleCheck, ClipboardList, CircleDashed, CircleX, Crosshair, ExternalLink, Flame, KeyRound, ListChecks, Rocket, Server, ShieldAlert, TriangleAlert, Zap } from "lucide-react";
import Link from "next/link";
import { useMemo, useState } from "react";
import { useApp, useWsHref } from "../providers";
import { CodeView } from "../research/query-block";
import { Badge, Pill, SeverityBadge } from "../ui/badges";
import { ButtonLink, CopyButton } from "../ui/button";
import { Alert, SkeletonRows } from "../ui/feedback";
import { Segmented, Select } from "../ui/forms";
import { Drawer } from "../ui/overlay";
import { HunterCockpit, type CockpitDetection, type CockpitReliability } from "../hunt/cockpit";
import { useApi } from "@/lib/hooks";
import { relative, utc } from "@/lib/format";
import { BAND, DIALECT_LABEL } from "@/lib/sectors";
import {
  EXPLOITATION, EXPOSURE, HUNT, LANGUAGE, READINESS, isRelevant, visibleMappings,
  type ClientThreatMapping, type MappedSource, type QueryLanguage, type RadarFilters, type RadarResponse, type RadarThreat,
} from "@/lib/radar";

/* ------------------------------------------------------------------------------------------------------------------
 * Filter bar
 * ---------------------------------------------------------------------------------------------------------------- */

export function RadarFilterBar({ value, onChange, workspaces }:
  { value: RadarFilters; onChange: (f: RadarFilters) => void; workspaces: RadarResponse["workspaces"] }) {
  const set = <K extends keyof RadarFilters>(k: K, v: RadarFilters[K]) => onChange({ ...value, [k]: v });
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-md border border-line bg-surface px-3 py-2.5">
      <FilterGroup label="Client">
        <Select size="sm" ariaLabel="Client" value={value.ws} onChange={(v) => set("ws", v)} className="min-w-[160px]"
          options={[{ value: "all", label: "All clients" }, ...workspaces.map((w) => ({ value: w.id, label: w.name }))]} />
      </FilterGroup>
      <FilterGroup label="Exposure">
        <Segmented size="sm" ariaLabel="Exposure" value={value.exposure} onChange={(v) => set("exposure", v)}
          options={[{ value: "exposed", label: "Relevant only" }, { value: "all", label: "All" }]} />
      </FilterGroup>
      <FilterGroup label="Hunt readiness">
        <Segmented size="sm" ariaLabel="Hunt readiness" value={value.readiness} onChange={(v) => set("readiness", v)}
          options={[{ value: "any", label: "Any" }, { value: "ready", label: "Ready" }, { value: "blind_spot", label: "Blind spots" }]} />
      </FilterGroup>
      <FilterGroup label="Exploitation">
        <Segmented size="sm" ariaLabel="Exploitation status" value={value.exploitation} onChange={(v) => set("exploitation", v)}
          options={[{ value: "any", label: "Any" }, { value: "cisa_kev", label: "CISA KEV" }, { value: "zero_day", label: "Zero-day" }]} />
      </FilterGroup>
    </div>
  );
}

function FilterGroup({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex min-w-0 items-center gap-2">
      <span className="text-caption font-semibold text-fg-muted">{label}</span>
      <div className="min-w-0 overflow-x-auto">{children}</div>
    </div>
  );
}

/* ------------------------------------------------------------------------------------------------------------------
 * Summary strip
 * ---------------------------------------------------------------------------------------------------------------- */

export function RadarSummary({ threats, filters }: { threats: RadarThreat[]; filters: RadarFilters }) {
  const scoped = threats.flatMap((t) => t.mappings.filter((m) => filters.ws === "all" || m.workspace_id === filters.ws));
  const exposed = scoped.filter(isRelevant);
  const tiles = [
    { label: "Active threats", value: threats.length, hint: `${threats.filter((t) => t.exploitation_status.includes("cisa_kev")).length} on CISA KEV`, tone: "var(--text-primary)" },
    { label: "Relevant client pairs", value: exposed.length, hint: `${scoped.filter((m) => m.sector.band === "critical" || m.sector.band === "high").length} high sector relevance`, tone: "var(--danger)" },
    { label: "Blind spots on exposed", value: exposed.filter((m) => m.readiness.status === "blind_spot").length,
      hint: `${exposed.filter((m) => m.readiness.status === "partial").length} on a workaround`, tone: "var(--warning)" },
    { label: "Relevant, not hunted", value: exposed.filter((m) => m.hunt.status === "not_hunted").length,
      hint: `${exposed.filter((m) => m.hunt.status === "suspicious").length} suspicious`, tone: "var(--accent-text)" },
  ];
  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {tiles.map((t) => (
        <div key={t.label} className="rounded-md border border-line bg-surface px-4 py-3">
          <div className="text-caption font-semibold text-fg-muted">{t.label}</div>
          <div className="mt-1 text-[28px] leading-8 font-[650] tabular" style={{ color: t.tone }}>{t.value}</div>
          <div className="text-caption text-fg-muted">{t.hint}</div>
        </div>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------------------------------------------------------
 * Threat card
 * ---------------------------------------------------------------------------------------------------------------- */

export function ThreatCard({ threat, filters, onOpen }:
  { threat: RadarThreat; filters: RadarFilters; onOpen: (threatId: string, workspaceId: string) => void }) {
  const mappings = visibleMappings(threat, filters);
  const hidden = threat.mappings.length - mappings.length;
  return (
    <article className="min-w-0 rounded-md border border-line bg-surface" aria-labelledby={`${threat.id}-title`}>
      {/* Header */}
      <header className="flex flex-wrap items-start gap-x-4 gap-y-2 border-b border-line px-4 py-3.5">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <SeverityBadge severity={threat.severity} />
            {threat.exploited_in_wild && <Pill tone="danger" icon={<Flame />}>Exploited in wild</Pill>}
            {threat.exploitation_status.map((e) => <Badge key={e} tone={EXPLOITATION[e].tone}>{EXPLOITATION[e].label}</Badge>)}
          </div>
          <h2 id={`${threat.id}-title`} className="mt-2 text-h3 font-semibold">{threat.title}</h2>
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
            {threat.cves.map((c) => (
              <Link key={c} href={`https://nvd.nist.gov/vuln/detail/${c}`} target="_blank" rel="noreferrer"
                className="inline-flex h-[22px] items-center gap-1 rounded-full border border-line-strong px-2 font-mono text-mono-sm hover:bg-subtle">
                {c}<ExternalLink className="size-3 text-fg-muted" />
              </Link>
            ))}
            {threat.affected_technologies.map((t) => <Badge key={t.tag} mono tone="neutral">{t.tag}</Badge>)}
          </div>
        </div>
        <div className="shrink-0 text-right text-caption text-fg-muted">
          <div><span className="font-mono">{threat.id}</span> · first seen {relative(threat.first_seen)}</div>
          {threat.kev_due && <div className="mt-0.5 font-semibold text-danger">KEV due {utc(threat.kev_due, false)}</div>}
          <ButtonLink size="sm" className="mt-2" icon={<Zap />}
            href={threat.cves[0] ? `/zeroday?cve=${encodeURIComponent(threat.cves[0])}` : `/zeroday?product=${encodeURIComponent(threat.title)}&description=${encodeURIComponent(threat.blast_radius_summary || threat.title)}`}>
            ⚡ Zero-Day Fast-Track</ButtonLink>
        </div>
      </header>

      {/* What it impacts */}
      <section className="border-b border-line px-4 py-3.5" aria-label="What it impacts">
        <p className="text-body-sm text-fg-strong">{threat.blast_radius_summary}</p>
        <div className="mt-3 grid gap-4 md:grid-cols-3">
          <ImpactCol icon={<Server />} label={threat.affected_versions.length ? "Affected versions" : "Affected technology"}>
            <ul className="space-y-0.5">{(threat.affected_versions.length ? threat.affected_versions : threat.affected_technologies.map((t) => t.label)).map((v) => <li key={v}>{v}</li>)}</ul>
          </ImpactCol>
          <ImpactCol icon={<Crosshair />} label="Attacker capability">
            <div className="font-semibold text-fg">{threat.attacker_capability}</div>
            <ul className="mt-1 space-y-0.5 text-fg-muted">{threat.attack_vectors.map((v) => <li key={v}>{v}</li>)}</ul>
          </ImpactCol>
          <ImpactCol icon={<ShieldAlert />} label="Business risk">{threat.business_risk}</ImpactCol>
        </div>
      </section>

      {/* Per-client mapping grid */}
      <section className="px-4 py-3.5" aria-label="Client mapping">
        <div className="mb-2 flex items-center justify-between gap-2">
          <h3 className="text-h4 font-semibold">Clients</h3>
          {hidden > 0 && <span className="text-caption text-fg-muted">{hidden} hidden by filters</span>}
        </div>
        <div className="grid gap-2 sm:grid-cols-2">
          {mappings.map((m) => <ClientBadge key={m.workspace_id} m={m} onClick={() => onOpen(threat.id, m.workspace_id)} />)}
        </div>
      </section>

      <ThreatCockpit threatId={threat.id} />
    </article>
  );
}

function ImpactCol({ icon, label, children }: { icon: React.ReactNode; label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0 text-body-sm">
      <div className="mb-1 flex items-center gap-1.5 text-caption font-semibold text-fg-muted [&_svg]:size-3.5">{icon}{label}</div>
      {children}
    </div>
  );
}

function ClientBadge({ m, onClick }: { m: ClientThreatMapping; onClick: () => void }) {
  const na = m.exposure.status === "not_applicable";
  const matched = m.exposure.matched[0];
  const band = BAND[m.sector.band];
  return (
    <button type="button" onClick={onClick} aria-label={`Open hunt details for ${m.workspace_name}`}
      className={clsx("group min-w-0 rounded-md border bg-surface px-3 py-2.5 text-left transition-colors hover:border-line-hover hover:bg-subtle focus-visible:outline-2 focus-visible:outline-accent",
        m.exposure.status === "exposed" ? "border-line-strong" : "border-line", na && "opacity-70")}>
      <div className="flex items-center gap-2">
        <span className="size-2.5 shrink-0 rounded-[2px]" style={{ background: m.color }} />
        <span className="min-w-0 flex-1 truncate text-[14px] font-semibold">{m.workspace_name}</span>
        <ChevronRight className="size-4 shrink-0 text-fg-muted group-hover:text-fg" />
      </div>
      <div className="mt-0.5 truncate pl-[18px] text-mono-sm text-fg-muted" title={m.exposure.reason}>
        {matched ? <span className="font-mono">{matched.name} {matched.version}</span>
          : <>{m.sector.sector_label ?? "No sector"}{m.mode === "sector" && " · sector-only"}</>}
      </div>
      <dl className="mt-2 grid grid-cols-3 gap-1.5">
        <StatusCell label="Relevance">
          <Pill tone={band.tone} title={`${band.label} sector relevance. ${m.sector.factors.map((f) => `+${f.points} ${f.evidence}`).join(" · ")}`}>{m.sector.score}</Pill>
        </StatusCell>
        <StatusCell label="Logs">
          {na ? <span className="text-caption text-fg-muted">—</span> : <Pill tone={READINESS[m.readiness.status].tone}>{READINESS[m.readiness.status].short}</Pill>}
        </StatusCell>
        <StatusCell label="Hunt"><Pill tone={HUNT[m.hunt.status].tone} outline={m.hunt.status === "not_hunted"}>{HUNT[m.hunt.status].label}</Pill></StatusCell>
      </dl>
    </button>
  );
}

function StatusCell({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] leading-4 font-semibold text-fg-muted">{label}</dt>
      <dd className="mt-0.5 min-w-0">{children}</dd>
    </div>
  );
}

/* ------------------------------------------------------------------------------------------------------------------
 * Client hunt drawer
 * ---------------------------------------------------------------------------------------------------------------- */

export function ClientHuntDrawer({ threat, mapping, onClose }: { threat: RadarThreat | null; mapping: ClientThreatMapping | null; onClose: () => void }) {
  const wsHref = useWsHref();
  const { user } = useApp();
  const canEdit = user?.role === "lead" || user?.role === "admin";
  const open = !!threat && !!mapping;
  return (
    <Drawer open={open} onClose={onClose} width={680}
      actions={mapping && (
        <ButtonLink size="sm" icon={<ClipboardList />} href={`/settings/clients/${mapping.workspace_id}`}>
          {canEdit ? "Edit inventory" : "View inventory"}
        </ButtonLink>
      )}
      title={mapping ? <span className="flex items-center gap-2"><span className="size-3 rounded-[2px]" style={{ background: mapping.color }} />{mapping.workspace_name}</span> : ""}
      subtitle={threat ? <>{threat.title} · <span className="font-mono">{threat.cves.join(", ")}</span></> : undefined}>
      {threat && mapping && (
        <div className="space-y-6">
          <div className="flex flex-wrap gap-2">
            <Pill tone={BAND[mapping.sector.band].tone}>Sector relevance {mapping.sector.score} · {BAND[mapping.sector.band].label}</Pill>
            {mapping.mode === "inventory" && <Pill tone={EXPOSURE[mapping.exposure.status].tone}>{EXPOSURE[mapping.exposure.status].label}</Pill>}
            <Pill tone={READINESS[mapping.readiness.status].tone}>Logs: {READINESS[mapping.readiness.status].label}</Pill>
            <Pill tone={HUNT[mapping.hunt.status].tone} outline={mapping.hunt.status === "not_hunted"}>Hunt: {HUNT[mapping.hunt.status].label}</Pill>
          </div>

          <DrawerSection title="Sector impact rationale">
            <SectorRationale mapping={mapping} />
          </DrawerSection>

          {mapping.mode === "sector" ? (<>
            <DrawerSection title="Environment prerequisites checklist">
              <PrereqChecklist mapping={mapping} />
              {threat.fix && <p className="mt-2 text-body-sm text-fg-muted"><span className="font-semibold text-fg">Fix: </span>{threat.fix}</p>}
            </DrawerSection>
            <DrawerSection title={`Dialect-mapped queries (${DIALECT_LABEL[mapping.hunt_pack.dialect]})`}>
              <HuntPackQueries mapping={mapping} />
            </DrawerSection>
          </>) : (<>
          <DrawerSection title="Why this client is impacted (verified by inventory)">
            <p className="text-body-sm text-fg-strong">{mapping.exposure.reason}</p>
            {mapping.exposure.matched.length > 0 && (
              <ul className="mt-2 space-y-2">
                {mapping.exposure.matched.map((t) => (
                  <li key={t.tag} className="rounded-sm border border-line px-3 py-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge mono tone="danger">{t.tag}</Badge>
                      <span className="text-[14px] font-semibold">{t.name}</span>
                      {t.version && <span className="font-mono text-mono-sm text-fg-muted">{t.version}</span>}
                    </div>
                    {t.assets.length > 0 && (
                      <div className="mt-1.5 flex flex-wrap gap-1">{t.assets.map((a) => <Badge key={a} mono>{a}</Badge>)}</div>
                    )}
                  </li>
                ))}
              </ul>
            )}
            {threat.fix && <p className="mt-2 text-body-sm text-fg-muted"><span className="font-semibold text-fg">Fix: </span>{threat.fix}</p>}
          </DrawerSection>

          <DrawerSection title="What is required to hunt it">
            {mapping.readiness.status === "blind_spot" && (
              <Alert tone="danger" title="Blind spot">
                {mapping.readiness.missing.map((m) => (
                  <div key={m.category}>
                    Missing <strong>{m.label}</strong> (<span className="font-mono">{m.expected_sourcetypes.join(", ")}</span>)
                    {m.fallbacks.length > 0 ? `. Fallbacks (${m.fallbacks.join(", ")}) are not ingested either.` : ". No fallback source can stand in."}
                  </div>
                ))}
              </Alert>
            )}
            {mapping.readiness.status === "partial" && (
              <Alert tone="warning" title="Partial: hunting on a workaround">
                {mapping.readiness.workarounds.map((w) => (
                  <div key={w.category}><strong>{w.label}</strong> is not ingested; using {w.via} (<span className="font-mono">{w.ref}</span>). {w.note}</div>
                ))}
              </Alert>
            )}
            <ul className="mt-3 space-y-2">
              {mapping.requirements.sources.map((s) => <SourceRow key={s.requirement_id} s={s} />)}
            </ul>
            {mapping.requirements.permissions.length > 0 && (
              <Checklist icon={<KeyRound />} title="Permissions" items={mapping.requirements.permissions} />
            )}
            {mapping.requirements.prerequisites.length > 0 && (
              <Checklist icon={<ListChecks />} title="Hunt prerequisites" items={mapping.requirements.prerequisites} />
            )}
          </DrawerSection>

          <DrawerSection title="Client-mapped query">
            <QueryPreview mapping={mapping} />
          </DrawerSection>
          </>)}

          <div className="sticky bottom-0 -mx-5 -mb-4 flex flex-wrap items-center gap-3 border-t border-line bg-raised px-5 py-3">
            <div className="min-w-0 flex-1 text-body-sm">
              {mapping.hunt.research_id ? (
                <Link href={wsHref(`/research/${mapping.hunt.research_id}`)} className="font-semibold text-accent-text hover:underline">
                  <span className="font-mono">{mapping.hunt.research_id}</span> · {HUNT[mapping.hunt.status].label}
                </Link>
              ) : <span className="text-fg-muted">No research run for this threat and client yet.</span>}
              {mapping.hunt.summary && <div className="truncate text-caption text-fg-muted" title={mapping.hunt.summary}>{mapping.hunt.summary}</div>}
            </div>
            <ButtonLink variant="primary" icon={<Rocket />}
              href={wsHref(`/research/new?${new URLSearchParams([["from", "radar"], ["seed", mapping.launch.seed], ...mapping.launch.workspace_ids.map((w) => ["targets", w])]).toString()}`)}>
              Launch full research run
            </ButtonLink>
          </div>
        </div>
      )}
    </Drawer>
  );
}

function DrawerSection({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section>
      <h3 className="mb-2 text-h4 font-semibold">{title}</h3>
      {children}
    </section>
  );
}

const SOURCE_STATE = {
  active: { icon: <CircleCheck className="text-success" />, label: "Ingested" },
  fallback: { icon: <TriangleAlert className="text-warning" />, label: "Workaround" },
  missing: { icon: <CircleX className="text-danger" />, label: "Not ingested" },
} as const;

function SourceRow({ s }: { s: MappedSource }) {
  const st = SOURCE_STATE[s.state];
  return (
    <li className="rounded-sm border border-line px-3 py-2.5">
      <div className="flex items-start gap-2">
        <span className="mt-0.5 shrink-0 [&_svg]:size-4" aria-label={st.label}>{s.required || s.state !== "missing" ? st.icon : <CircleDashed className="text-fg-faint" />}</span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[14px] font-semibold">{s.label}</span>
            <Badge tone={s.required ? "accent" : "muted"}>{s.required ? "Required" : "Optional"}</Badge>
            <span className="text-caption text-fg-muted">{st.label}{s.via ? ` via ${s.via}` : ""}</span>
          </div>
          {s.ref && (
            <div className="mt-1.5 flex items-center gap-1.5">
              <code className="min-w-0 flex-1 truncate rounded-sm bg-code px-2 py-1 font-mono text-mono-sm" title={s.ref}>{s.ref}</code>
              <CopyButton iconOnly text={s.ref} label="Copy source" />
            </div>
          )}
          {s.state !== "active" && (
            <div className="mt-1 text-caption text-fg-muted">
              Expected: <span className="font-mono">{s.expected_sourcetypes.join(", ")}</span>
              {s.event_ids.length > 0 && <> · events <span className="font-mono">{s.event_ids.join(", ")}</span></>}
            </div>
          )}
          {s.note && <div className="mt-1 text-caption text-fg-muted">{s.note}</div>}
          {s.fields.length > 0 && (
            <div className="mt-1.5 flex flex-wrap gap-1">
              {s.fields.map((f) => (
                <Badge key={f.name} mono tone={f.present ? "success" : "warning"} title={f.present ? "Field extracted" : "Field not extracted on this source"}>
                  {f.present ? "✓" : "✗"} {f.name}
                </Badge>
              ))}
            </div>
          )}
          {s.hunt_indicators.length > 0 && (
            <ul className="mt-1.5 list-disc space-y-0.5 pl-4 text-caption text-fg-strong">
              {s.hunt_indicators.map((h) => <li key={h}>{h}</li>)}
            </ul>
          )}
        </div>
      </div>
    </li>
  );
}

function Checklist({ icon, title, items }: { icon: React.ReactNode; title: string; items: string[] }) {
  return (
    <div className="mt-3">
      <div className="mb-1 flex items-center gap-1.5 text-caption font-semibold text-fg-muted [&_svg]:size-3.5">{icon}{title}</div>
      <ul className="space-y-1 text-body-sm">
        {items.map((p) => (
          <li key={p} className="flex gap-2"><span aria-hidden className="mt-[3px] size-3 shrink-0 rounded-[3px] border border-line-strong" />{p}</li>
        ))}
      </ul>
    </div>
  );
}

function QueryPreview({ mapping }: { mapping: ClientThreatMapping }) {
  const queries = mapping.requirements.queries;
  const langs = useMemo(() => Array.from(new Set(queries.map((q) => q.language))), [queries]);
  const [lang, setLang] = useState<QueryLanguage>(langs[0] ?? "sigma");
  const current = langs.includes(lang) ? lang : langs[0];
  if (!queries.length) return <p className="text-body-sm text-fg-muted">No query can run on this client&apos;s current telemetry.</p>;
  const shown = queries.filter((q) => q.language === current);
  return (
    <div className="space-y-3">
      {langs.length > 1 && (
        <Segmented size="sm" ariaLabel="Query language" value={current} onChange={setLang}
          options={langs.map((l) => ({ value: l, label: LANGUAGE[l].label }))} />
      )}
      {current === "sigma" && mapping.readiness.status === "blind_spot" && (
        <p className="text-caption text-fg-muted">Portable Sigma rule for when the missing source is onboarded; it cannot run on today&apos;s telemetry.</p>
      )}
      {shown.map((q) => (
        <div key={q.id} className="overflow-hidden rounded-sm border border-line">
          <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
            <Badge tone="accent">{LANGUAGE[q.language].label}</Badge>
            {q.fallback && <Badge tone="warning">Workaround</Badge>}
            <span className="min-w-0 flex-1 text-[14px] font-semibold">{q.title}</span>
            <CopyButton text={q.body} label="Copy query" />
          </div>
          <CodeView body={q.body} platform={LANGUAGE[q.language].platform} maxLines={14} />
          <div className="border-t border-line px-3 py-1.5 text-caption text-fg-muted">Runs on {q.relies_on}</div>
        </div>
      ))}
    </div>
  );
}

/** Compact row for the workbench list rail. */
export function ThreatRow({ threat, filters }: { threat: RadarThreat; filters: RadarFilters }) {
  const ms = visibleMappings(threat, filters);
  const exposed = ms.filter(isRelevant).length;
  const top = Math.max(0, ...ms.map((m) => m.sector.score));
  const blind = ms.filter((m) => m.exposure.status === "exposed" && m.readiness.status === "blind_spot").length;
  return (
    <span className="block min-w-0">
      <span className="flex flex-wrap items-center gap-1.5">
        <SeverityBadge severity={threat.severity} />
        {threat.exploitation_status.map((e) => <Badge key={e} tone={EXPLOITATION[e].tone}>{EXPLOITATION[e].label}</Badge>)}
      </span>
      <span className="mt-1 line-clamp-2 block text-[14px] font-semibold text-fg">{threat.title}</span>
      <span className="mt-1 flex flex-wrap items-center gap-x-2 text-caption text-fg-muted">
        <span className="font-mono">{threat.cves.join(", ")}</span>
        {exposed > 0 && <span className="text-danger">{exposed} relevant</span>}
        {top > 0 && <span>top sector score {top}</span>}
        {blind > 0 && <span className="text-warning">{blind} blind spot{blind > 1 ? "s" : ""}</span>}
      </span>
    </span>
  );
}


/* ------------------------------------------------------------------------------------------------------------------
 * Sector-first hunt pack
 * ---------------------------------------------------------------------------------------------------------------- */

const FACTOR_LABEL = { explicit_targeting: "Sector targeting", actor_history: "Actor history", technology: "Technology alignment" } as const;
const FACTOR_MAX = { explicit_targeting: 40, actor_history: 35, technology: 25 } as const;

function SectorRationale({ mapping }: { mapping: ClientThreatMapping }) {
  const r = mapping.sector;
  return (
    <div className="space-y-2">
      <div className="flex items-center gap-3">
        <div className="relative h-2 flex-1 overflow-hidden rounded-full bg-subtle" aria-hidden>
          <div className="h-full rounded-full" style={{ width: `${r.score}%`, background: r.score >= 75 ? "var(--sev-critical)" : r.score >= 50 ? "var(--sev-high)" : r.score >= 25 ? "var(--sev-medium)" : "var(--g-400)" }} />
        </div>
        <span className="text-h4 font-semibold tabular">{r.score}<span className="text-caption text-fg-muted">/100</span></span>
      </div>
      <ul className="space-y-1 text-body-sm">
        {(["explicit_targeting", "actor_history", "technology"] as const).map((k) => {
          const f = r.factors.find((x) => x.kind === k);
          return (
            <li key={k} className="flex gap-2">
              <span className="w-12 shrink-0 text-right font-mono text-mono-sm tabular text-fg-muted">{f ? `+${f.points}` : "0"}/{FACTOR_MAX[k]}</span>
              <span><span className="font-semibold">{FACTOR_LABEL[k]}</span>{f ? ` · ${f.evidence}` : <span className="text-fg-muted"> · no signal</span>}</span>
            </li>
          );
        })}
      </ul>
      <p className="text-body-sm text-fg-strong">{mapping.hunt_pack.rationale}</p>
      {mapping.mode === "sector" && (
        <p className="text-caption text-fg-muted">Sector-only client: ThreatLens holds no logs, telemetry or asset data for {mapping.workspace_name}. Verify the prerequisites below in your environment.</p>
      )}
    </div>
  );
}

function PrereqChecklist({ mapping }: { mapping: ClientThreatMapping }) {
  return (
    <ul className="space-y-2">
      {mapping.hunt_pack.prerequisites.map((p, i) => (
        <li key={i} className="flex gap-2 rounded-sm border border-line px-3 py-2">
          <span aria-hidden className="mt-[3px] size-3.5 shrink-0 rounded-[3px] border border-line-strong" />
          <div className="min-w-0 flex-1 text-body-sm">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-semibold">{p.verify}</span>
              <Badge tone={p.required ? "accent" : "muted"}>{p.kind === "technology" ? "Deployment" : p.required ? "Required log source" : "Optional log source"}</Badge>
            </div>
            {p.log_source && <div className="mt-0.5 text-caption text-fg-muted">Expected: <span className="font-mono">{p.log_source}</span></div>}
            {p.placeholder && <div className="mt-0.5 text-caption text-fg-muted">Replace <code className="rounded-sm bg-code px-1 font-mono">{p.placeholder}</code> with yours</div>}
            {p.detail && <div className="mt-0.5 text-caption text-fg-muted">{p.detail}</div>}
          </div>
        </li>
      ))}
    </ul>
  );
}

function HuntPackQueries({ mapping }: { mapping: ClientThreatMapping }) {
  const qs = mapping.hunt_pack.queries;
  if (!qs.length) return <p className="text-body-sm text-fg-muted">No hunt query is published for this threat yet.</p>;
  return (
    <div className="space-y-3">
      {qs.map((q) => (
        <div key={`${q.dialect}-${q.id}`} className="overflow-hidden rounded-sm border border-line">
          <div className="flex flex-wrap items-center gap-2 border-b border-line px-3 py-2">
            <Badge tone="accent">{DIALECT_LABEL[q.dialect]}</Badge>
            {q.fallback && <Badge tone="warning">Workaround</Badge>}
            <span className="min-w-0 flex-1 text-[14px] font-semibold">{q.title}</span>
            <CopyButton text={q.body} label="Copy query" />
          </div>
          <CodeView body={q.body} platform={q.dialect === "kql" ? "kql_sentinel" : q.dialect} maxLines={14} />
          {q.lint.length > 0 && (
            <div className="border-t border-line bg-warning-soft px-3 py-1.5 text-caption text-warning">
              {q.lint.map((l) => l.message).join(" · ")}
            </div>
          )}
          <div className="border-t border-line px-3 py-1.5 text-caption text-fg-muted">Needs {q.relies_on}</div>
        </div>
      ))}
    </div>
  );
}


/** Hunter's Cockpit on a Threat Radar card: Sigma-canonical detections for every tool from the threat's archetype,
 *  next to the client-specific hunt pack (in each client's drawer). */
function ThreatCockpit({ threatId }: { threatId: string }) {
  const { data } = useApi<{ archetype: { id: string; label: string }; brief: string[]; prerequisites: string[]; reliability: CockpitReliability;
    detections: CockpitDetection[] }>(`/api/radar/threats/${encodeURIComponent(threatId)}/cockpit`);
  return (
    <section className="border-t border-line px-4 py-3.5" aria-label="Hunter's Cockpit">
      <h3 className="text-h4 font-semibold">Hunter&apos;s Cockpit</h3>
      <p className="mb-3 text-caption text-fg-muted">
        {data ? <>{data.archetype.label} detections in 12 tools (Broad Sweep / Strict). Each client&apos;s drawer has the hunt pack tuned to this threat and that client&apos;s indexes.</> : "Loading detections…"}
      </p>
      {data ? <HunterCockpit id={`radar-${threatId}`} brief={data.brief} prerequisites={data.prerequisites} reliability={data.reliability} detections={data.detections} />
        : <SkeletonRows rows={3} />}
    </section>
  );
}
