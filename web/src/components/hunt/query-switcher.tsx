"use client";

import clsx from "clsx";
import { AlertTriangle, ChevronDown, Database, FileCog, Info, ShieldQuestion } from "lucide-react";
import { useMemo } from "react";
import { CopyButton } from "@/components/ui/button";
import { Segmented } from "@/components/ui/forms";
import { Menu } from "@/components/ui/overlay";
import { DIALECTS, TOOL_TABS, tabOf, type DialectId, type DialectQueries, type Gotcha, type Variant } from "@/lib/dialects";

const GOTCHA_ICON: Record<Gotcha["kind"], React.ReactNode> = {
  log_source: <Database />, prerequisite: <FileCog />, field_mapping: <Info />, verify: <ShieldQuestion />,
};
const GOTCHA_LABEL: Record<Gotcha["kind"], string> = { log_source: "Log source", prerequisite: "Prerequisite", field_mapping: "Field note", verify: "Verify" };

/** Multi-tool query switcher: tool tabs (overflow menu for Defender XDR / Sumo Logic), Elastic EQL vs ES|QL,
 *  Broad Sweep vs Strict, one-click copy, and the Telemetry & Field Gotchas strip. Controlled: the caller owns the
 *  dialect + variant so they stay in sync across detections and stages. */
export function QuerySwitcher({ queries, dialect, onDialect, variant, onVariant, same, summaries, className }: {
  queries: Partial<Record<DialectId, DialectQueries>>; dialect: DialectId; onDialect: (d: DialectId) => void;
  variant: Variant; onVariant: (v: Variant) => void; same?: boolean; summaries?: { broad: string; strict: string }; className?: string;
}) {
  const tab = tabOf(dialect);
  const primary = TOOL_TABS.filter((t) => !t.overflow);
  const overflow = TOOL_TABS.filter((t) => t.overflow);
  const q = queries[dialect];
  const rendered = q?.[variant] ?? null;
  const gotchas = useMemo(() => q?.gotchas ?? [], [q]);

  return (
    <div className={clsx("overflow-hidden rounded-md border border-line bg-surface", className)}>
      <div className="flex items-center gap-1 overflow-x-auto border-b border-line px-2 pt-1.5" role="tablist" aria-label="Query tool">
        {primary.map((t) => {
          const on = t.id === tab.id;
          const has = t.dialects.some((d) => queries[d]?.broad || queries[d]?.strict);
          return (
            <button key={t.id} role="tab" aria-selected={on} onClick={() => onDialect(t.dialects[0])}
              className={clsx("shrink-0 rounded-t-sm border-b-2 px-2.5 py-1.5 text-body-sm font-semibold whitespace-nowrap",
                on ? "border-accent text-fg" : "border-transparent text-fg-muted hover:text-fg", !has && "opacity-50")}>
              {t.label}
            </button>
          );
        })}
        <Menu width={200} items={overflow.map((t) => ({ label: t.label, onSelect: () => onDialect(t.dialects[0]) }))}
          trigger={(p) => (
            <button {...p} className={clsx("flex shrink-0 items-center gap-1 rounded-t-sm border-b-2 px-2.5 py-1.5 text-body-sm font-semibold whitespace-nowrap",
              tab.overflow ? "border-accent text-fg" : "border-transparent text-fg-muted hover:text-fg")}>
              {tab.overflow ? tab.label : "More"}<ChevronDown className="size-3.5" />
            </button>
          )} />
      </div>

      <div className="flex flex-wrap items-center gap-2 px-3 py-2">
        {tab.dialects.length > 1 && (
          <Segmented size="sm" ariaLabel="Elastic language" value={dialect} onChange={onDialect}
            options={tab.dialects.map((d) => ({ value: d, label: DIALECTS[d].short }))} />
        )}
        <Segmented<Variant> size="sm" ariaLabel="Query variant" value={variant} onChange={onVariant}
          options={[{ value: "broad", label: "Broad Sweep" }, { value: "strict", label: "Strict" }]} />
        <span className="text-caption text-fg-muted">{DIALECTS[dialect].label}{rendered ? ` · ${rendered.engine}` : ""}</span>
        <span className="ml-auto">{rendered && <CopyButton text={rendered.body} label="Copy" />}</span>
      </div>

      {summaries && (
        <p className="px-3 pb-2 text-caption text-fg-muted">
          <span className="font-semibold text-fg-strong">{variant === "broad" ? "Broad Sweep" : "Strict"}:</span>{" "}
          {variant === "broad" ? summaries.broad : summaries.strict}
          {same && " (no further narrowing: Broad and Strict are the same for this detection)"}
        </p>
      )}

      {rendered ? (
        <pre className="max-h-[360px] overflow-auto border-y border-line bg-code px-3 py-2.5 font-mono text-mono-sm whitespace-pre-wrap break-all"
          data-dialect={dialect} data-variant={variant}><code>{rendered.body}</code></pre>
      ) : (
        <div className="border-y border-line bg-subtle px-3 py-3 text-body-sm text-fg-muted">
          No {DIALECTS[dialect].label} query for this detection: {q?.unsupported ?? "this telemetry is not available in this tool"}.
        </div>
      )}
      {rendered && rendered.lint.length > 0 && (
        <ul className="border-b border-line bg-warning-soft px-3 py-1.5 text-caption">
          {rendered.lint.map((l) => <li key={l} className="flex items-center gap-1.5"><AlertTriangle className="size-3.5 text-warning" />{l}</li>)}
        </ul>
      )}
      <GotchaStrip gotchas={gotchas} />
    </div>
  );
}

/** Telemetry & Field Gotchas: log source, prerequisites (GPO / Sysmon / agent) and field-mapping notes. */
export function GotchaStrip({ gotchas }: { gotchas: Gotcha[] }) {
  if (!gotchas.length) return null;
  return (
    <details className="group px-3 py-2" open={gotchas.some((g) => g.kind === "verify")}>
      <summary className="flex cursor-pointer list-none items-center gap-2 text-caption font-semibold text-fg-muted">
        <FileCog className="size-3.5" />Telemetry &amp; Field Gotchas
        <span className="font-normal">· {gotchas.find((g) => g.kind === "log_source")?.text}</span>
        <ChevronDown className="ml-auto size-3.5 transition-transform group-open:rotate-180" />
      </summary>
      <ul className="mt-2 space-y-1.5">
        {gotchas.filter((g) => g.kind !== "log_source").map((g, i) => (
          <li key={i} className={clsx("flex gap-2 text-caption [&_svg]:mt-0.5 [&_svg]:size-3.5 [&_svg]:shrink-0", g.kind === "verify" ? "text-warning" : "text-fg-strong")}>
            {GOTCHA_ICON[g.kind]}<span><span className="font-semibold">{GOTCHA_LABEL[g.kind]}:</span> {g.text}</span>
          </li>
        ))}
      </ul>
    </details>
  );
}
