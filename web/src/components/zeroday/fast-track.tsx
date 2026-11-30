"use client";

import { AlertTriangle, Building2, ExternalLink, FlaskConical, Search, ShieldAlert, Wrench, Zap } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { HunterCockpit, type CockpitDetection } from "@/components/hunt/cockpit";
import { useWsHref } from "@/components/providers";
import { Badge, Pill } from "@/components/ui/badges";
import { Button, ButtonLink } from "@/components/ui/button";
import { useToast } from "@/components/ui/feedback";
import { Field, Input, Textarea } from "@/components/ui/forms";
import { ReliabilityBadge } from "@/components/ui/reliability";
import { post } from "@/lib/api";
import type { ReliabilityCode } from "@/lib/sources";

export interface ZeroDayBrief {
  generated_at: string; query: { cve: string | null; product: string; description: string };
  cve: string | null; title: string; product: string; vendor: string; description: string;
  kev: { listed: boolean; date_added?: string | null; due_date?: string | null; required_action?: string | null; ransomware?: string | null } | null;
  epss: { epss: number; percentile: number; date?: string | null } | null;
  nvd: { status: string; published: string; cvss: { score: number; severity: string; vector?: string } | null; cwes: string[] } | null;
  cvss: number | null;
  lookups: Record<"kev" | "epss" | "nvd", string>;
  priority: { level: "act_now" | "high" | "monitor"; reasons: string[] };
  affected_versions: string[];
  workarounds: { text: string; source: string; link?: boolean }[];
  compromise_checks: string[];
  clients: { workspace_id: string; name: string; color: string; sector: string | null; sector_label: string | null; matched: { tag: string; name: string }[];
    sector_score: number; sector_band: string; platforms: string[]; dialect: string | null }[];
  archetype: { id: string; label: string };
  references: { title: string; url: string; code: ReliabilityCode; code_label: string; tier: string }[];
  corroboration: { state: "corroborated" | "single_source_unverified"; codes: ReliabilityCode[] };
  detections: (CockpitDetection & { stage: string; stage_no: number })[];
}

const PRIORITY = {
  act_now: { label: "Act now", tone: "danger" as const }, high: { label: "High", tone: "warning" as const }, monitor: { label: "Monitor", tone: "muted" as const },
};
const LOOKUP: Record<string, string> = { live: "live", cache: "cached", stale: "stale cache", unavailable: "unavailable", disabled: "enrichment off", feed: "KEV feed", no_cve: "no CVE" };

/** ⚡ Zero-Day Fast-Track: CVE or product + description → Zero-Day Action Card. */
export function ZeroDayFastTrack({ initial, autoRun, compact }: { initial?: { cve?: string; product?: string; description?: string }; autoRun?: boolean; compact?: boolean }) {
  const toast = useToast();
  const [cve, setCve] = useState(initial?.cve ?? "");
  const [product, setProduct] = useState(initial?.product ?? "");
  const [description, setDescription] = useState(initial?.description ?? "");
  const [busy, setBusy] = useState(false);
  const [brief, setBrief] = useState<ZeroDayBrief | null>(null);
  const ran = useRef(false);

  const run = async () => {
    setBusy(true);
    try {
      setBrief(await post<ZeroDayBrief>("/api/zeroday", { cve: cve.trim() || null, product, description }));
    } catch (e) { toast({ tone: "danger", message: (e as Error).message }); }
    finally { setBusy(false); }
  };
  useEffect(() => {
    if (autoRun && !ran.current && (initial?.cve || (initial?.product && initial?.description))) { ran.current = true; void run(); }
  });

  const ok = /^CVE-\d{4}-\d{4,7}$/i.test(cve.trim()) || (product.trim() && description.trim());
  return (
    <div className="space-y-5">
      <form className="rounded-md border border-line bg-surface p-4" onSubmit={(e) => { e.preventDefault(); if (ok) void run(); }}>
        <h3 className="flex items-center gap-2 text-h4 font-semibold"><Zap className="size-4 text-warning" />Zero-Day Fast-Track</h3>
        <p className="mb-3 text-caption text-fg-muted">Cross-checks CISA KEV, FIRST EPSS and NVD, maps the threat to your clients and returns Broad Sweep queries for every tool.</p>
        <div className={compact ? "space-y-3" : "grid gap-3 md:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]"}>
          <Field label="CVE" optional htmlFor="zd-cve"><Input id="zd-cve" value={cve} onChange={(e) => setCve(e.target.value)} placeholder="CVE-2026-12345" className="font-mono" /></Field>
          <Field label="Or product" optional htmlFor="zd-product"><Input id="zd-product" value={product} onChange={(e) => setProduct(e.target.value)} placeholder="Ivanti Connect Secure" /></Field>
        </div>
        <Field label="Description" optional help="Needed when there is no CVE yet: what is exploited and how." htmlFor="zd-desc" className="mt-3">
          <Textarea id="zd-desc" value={description} onChange={(e) => setDescription(e.target.value)} className="!min-h-[64px]"
            placeholder="Unauthenticated path traversal in the web portal leads to remote code execution…" />
        </Field>
        <Button type="submit" className="mt-3" variant="primary" icon={<Search />} loading={busy} disabled={!ok}>Build action card</Button>
      </form>
      {brief && <ActionCard b={brief} />}
    </div>
  );
}

export function ActionCard({ b }: { b: ZeroDayBrief }) {
  const wsHref = useWsHref();
  const p = PRIORITY[b.priority.level];
  const exposed = b.clients.filter((c) => c.matched.length);
  const brief = [
    `${b.title}${b.product && !b.title.includes(b.product) ? ` (${b.product})` : ""}: ${b.kev?.listed ? "exploited in the wild (CISA KEV)" : "exploitation not confirmed"}${b.cvss ? `, CVSS ${b.cvss}` : ""}.`,
    exposed.length ? `${exposed.map((c) => c.name).join(", ")} run${exposed.length === 1 ? "s" : ""} the affected technology: hunt there first.`
      : "No client inventory names the affected technology; sweep the estate with the Broad queries.",
    `Hunt it as a ${b.archetype.label} chain: entry point first, then follow-on activity (${b.detections.length} detections across the kill chain).`,
  ];
  return (
    <article className="space-y-4 rounded-md border border-line bg-surface p-4" aria-label="Zero-Day Action Card" data-zeroday={b.cve ?? b.product}>
      <header className="flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <Pill tone={p.tone} icon={<ShieldAlert />}>{p.label}</Pill>
            {b.cve && <Badge mono tone="neutral">{b.cve}</Badge>}
            {b.nvd?.cvss && <Badge tone={b.nvd.cvss.score >= 9 ? "critical" : b.nvd.cvss.score >= 7 ? "danger" : "warning"}>CVSS {b.nvd.cvss.score}</Badge>}
            <Badge tone="muted">{b.archetype.label}</Badge>
          </div>
          <h3 className="mt-2 text-h3 font-semibold">Zero-Day Action Card: {b.title}</h3>
          <p className="mt-1 text-caption text-fg-muted">{b.priority.reasons.join(" · ")}</p>
          <p className="mt-0.5 text-caption text-fg-faint">Lookups: {Object.entries(b.lookups).map(([k, v]) => `${k.toUpperCase()} ${LOOKUP[v] ?? v}`).join(" · ")}</p>
        </div>
        <ButtonLink size="sm" icon={<FlaskConical />} href={wsHref(`/attack-lab?study=${encodeURIComponent(b.cve ?? b.product)}`)}>Study in Attack Lab</ButtonLink>
      </header>
      {b.corroboration.state === "single_source_unverified" && (
        <p className="flex items-start gap-2 rounded-sm border px-3 py-2 text-body-sm" style={{ borderColor: "var(--warning)", background: "var(--warning-soft)" }}>
          <AlertTriangle className="mt-0.5 size-4 shrink-0" style={{ color: "var(--warning)" }} />
          Single-Source Unverified: no KEV, NVD or vendor advisory backs this yet. Verify before hunting.
        </p>
      )}
      {b.description && <p className="text-body-sm text-fg-strong">{b.description}</p>}

      <HunterCockpit id={`zd-${b.cve ?? b.product}`} defaultVariant="broad" brief={brief} detections={b.detections}
        reliability={{ codes: b.corroboration.codes, kev: b.kev, epss: b.epss, corroborated: b.corroboration.state === "corroborated" }}
        left={<>
          <Section icon={<Building2 />} title="Client exposure">
            <ul className="space-y-1 text-caption">
              {b.clients.slice(0, 6).map((c) => (
                <li key={c.workspace_id} className="flex flex-wrap items-center gap-1.5">
                  <span className="size-2 rounded-full" style={{ background: c.color }} /><span className="font-semibold">{c.name}</span>
                  {c.matched.length ? <Badge tone="danger">runs {c.matched.map((m) => m.name).join(", ")}</Badge> : <span className="text-fg-muted">no matching technology</span>}
                  {c.sector_label && <span className="text-fg-muted">· {c.sector_label} {c.sector_score ? `(${c.sector_score})` : ""}</span>}
                </li>
              ))}
            </ul>
          </Section>
          {b.affected_versions.length > 0 && (
            <Section icon={<ShieldAlert />} title="Affected versions">
              <ul className="space-y-0.5 font-mono text-mono-sm">{b.affected_versions.map((v) => <li key={v}>{v}</li>)}</ul>
            </Section>
          )}
          <Section icon={<Wrench />} title="Workarounds">
            <ul className="space-y-1.5 text-caption">
              {b.workarounds.map((w, i) => (
                <li key={i}>{w.link ? <a href={w.text} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent-text hover:underline">{w.source}<ExternalLink className="size-3" /></a>
                  : <>{w.text} <span className="text-fg-faint">· {w.source}</span></>}</li>
              ))}
            </ul>
          </Section>
          <Section icon={<Search />} title="Compromise check">
            <ol className="list-decimal space-y-1 pl-4 text-caption">{b.compromise_checks.map((c) => <li key={c}>{c}</li>)}</ol>
          </Section>
          {b.references.length > 0 && (
            <Section icon={<ExternalLink />} title="Sources">
              <ul className="space-y-1 text-caption">
                {b.references.slice(0, 6).map((r) => (
                  <li key={r.url} className="flex items-center gap-1.5"><ReliabilityBadge code={r.code} short />
                    <a href={r.url} target="_blank" rel="noreferrer" className="truncate text-accent-text hover:underline">{r.title}</a></li>
                ))}
              </ul>
            </Section>
          )}
        </>} />
    </article>
  );
}

function Section({ icon, title, children }: { icon: React.ReactNode; title: string; children: React.ReactNode }) {
  return (
    <div className="rounded-md border border-line bg-surface p-3">
      <h4 className="mb-2 flex items-center gap-1.5 text-caption font-semibold tracking-wide text-fg-muted uppercase [&_svg]:size-3.5">{icon}{title}</h4>
      {children}
    </div>
  );
}
