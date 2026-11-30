/** Query dialects: short internal ids (stored in the DB) mapped to display names, plus the cockpit switcher layout.
 *  Mirrors api/app/detection.py PLATFORMS and api/app/precision.py DIALECTS. */

export type DialectId = "spl" | "kql_sentinel" | "kql_defender" | "cql" | "s1ql" | "aql" | "eql" | "esql" | "xql" | "yaral" | "sumo" | "sigma";
export type Variant = "broad" | "strict";

export const DIALECTS: Record<DialectId, { label: string; short: string; lang: string }> = {
  spl: { label: "Splunk SPL", short: "SPL", lang: "spl" },
  kql_sentinel: { label: "Microsoft Sentinel KQL", short: "KQL", lang: "kql" },
  kql_defender: { label: "Defender XDR KQL", short: "KQL (MDE)", lang: "kql" },
  cql: { label: "CrowdStrike LogScale", short: "LogScale", lang: "cql" },
  s1ql: { label: "SentinelOne (S1QL 2.0)", short: "S1QL 2.0", lang: "s1ql" },
  aql: { label: "IBM QRadar (AQL)", short: "AQL", lang: "sql" },
  eql: { label: "Elastic EQL", short: "EQL", lang: "eql" },
  esql: { label: "Elastic ES|QL", short: "ES|QL", lang: "esql" },
  xql: { label: "Cortex XQL", short: "XQL", lang: "xql" },
  yaral: { label: "Google SecOps YARA-L", short: "YARA-L", lang: "yaral" },
  sumo: { label: "Sumo Logic", short: "Sumo", lang: "sumo" },
  sigma: { label: "Sigma", short: "Sigma", lang: "yaml" },
};

export type ToolTab = { id: string; label: string; dialects: DialectId[]; overflow?: boolean };

/** Switcher order: primary tools first; Defender XDR and Sumo Logic sit in the overflow menu. */
export const TOOL_TABS: ToolTab[] = [
  { id: "splunk", label: "Splunk", dialects: ["spl"] },
  { id: "sentinel", label: "Sentinel", dialects: ["kql_sentinel"] },
  { id: "crowdstrike", label: "CrowdStrike", dialects: ["cql"] },
  { id: "sentinelone", label: "SentinelOne", dialects: ["s1ql"] },
  { id: "qradar", label: "QRadar", dialects: ["aql"] },
  { id: "elastic", label: "Elastic", dialects: ["eql", "esql"] },
  { id: "sigma", label: "Sigma", dialects: ["sigma"] },
  { id: "xql", label: "XQL", dialects: ["xql"] },
  { id: "yaral", label: "YARA-L", dialects: ["yaral"] },
  { id: "defender", label: "Defender XDR", dialects: ["kql_defender"], overflow: true },
  { id: "sumo", label: "Sumo Logic", dialects: ["sumo"], overflow: true },
];

export const tabOf = (d: DialectId) => TOOL_TABS.find((t) => t.dialects.includes(d)) ?? TOOL_TABS[0];
export const isDialect = (v: unknown): v is DialectId => typeof v === "string" && v in DIALECTS;

/** The client's own dialect: its first configured query platform, else its coarse sector-profile dialect. */
export function defaultDialect(ws?: { platforms?: string[]; dialect?: string | null } | null): DialectId {
  const first = (ws?.platforms ?? []).find(isDialect);
  if (first) return first;
  const coarse: Record<string, DialectId> = { spl: "spl", kql: "kql_sentinel", aql: "aql", sigma: "sigma" };
  return coarse[ws?.dialect ?? ""] ?? "spl";
}

// ---- Detection payloads (api/app/precision.py)

export interface RenderedQuery { body: string; engine: string; lint: string[] }
export interface Gotcha { kind: "log_source" | "prerequisite" | "field_mapping" | "verify"; text: string }
export interface DialectQueries { broad: RenderedQuery | null; strict: RenderedQuery | null; unsupported: string | null; gotchas: Gotcha[] }

export interface Detection {
  id: string; title: string; technique_ids: string[]; category: string; category_label: string; fp_notes: string;
  broad_summary: string; strict_summary: string; same: boolean; queries: Partial<Record<DialectId, DialectQueries>>;
  behaviour_ref?: string; logic?: string;
}
