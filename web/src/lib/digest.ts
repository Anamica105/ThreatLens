/**
 * Digest & ingestion contract.
 *   GET /api/digest/clusters      DigestPage  (api/app/digest_view.py, clustering in api/app/digest.py)
 *   GET /api/feeds/health         { feeds: FeedHealthStatus[], ingest }   (api/app/feeds.py)
 *   GET /api/automation/rules     { rules: AutoRunRule[], status }        (api/app/autorun.py)
 */

export interface DigestSource {
  /** Position in the cluster; becomes the same S-number in Source discovery when research starts from the cluster. */
  id: string;
  url: string;
  title: string;
  publisher: string;
  vendor_id: string;
  published: string;
  reliability: string;
  government: boolean;
}

export interface DigestCluster {
  id: string; // DC-<hash of the oldest article URL>, stable as new articles join
  title: string;
  label: string;
  /** Two sentences: lead of the most reliable article + the most novel lead from another publisher. */
  summary: string;
  score: number;
  why: string[];
  /** Why the articles were grouped, e.g. "shared CVE-2026-123633", "Lazarus + 0.78 similarity". */
  grouped_by: string[];
  cves: string[];
  actors: string[];
  malware: string[];
  source_count: number;
  independent_vendors: number;
  government: string[];
  kev: boolean;
  first_seen: string;
  newest: string;
  sources: DigestSource[];
  impacts: { workspace_id: string; name: string; color: string; matched: { tag: string; name: string }[] }[];
  auto_research: {
    research_id: string; status: string; title: string; at: string | null; rule: string | null;
    iocs: number; hunts: number; workspace_ids: string[]; tokens: number | null;
  } | null;
  keys: string[];
}

export interface BriefingSummary {
  hours: number;
  articles: number;
  clusters: number;
  multi_source: number;
  auto_researched: number;
  auto_research_ids: string[];
  impacts: { workspace_id: string; name: string; threats: number }[];
}

export interface DigestPage {
  generated_at: string;
  window_hours: number;
  clusters: DigestCluster[];
  briefing: BriefingSummary;
  ingest: { at?: string; added?: number; updated?: number; feeds_ok?: number; feeds_total?: number; ok?: boolean };
}

export type FeedHealth = "healthy" | "degraded" | "failing" | "unknown";

export interface FeedHealthStatus {
  vendor_id: string;
  name: string;
  kind: "rss" | "kev_json";
  government: boolean;
  reliability: string;
  primary_url: string;
  fallback_urls: string[];
  status: FeedHealth;
  last_success: string | null;
  last_attempt: string | null;
  url_used: string | null;
  used_fallback: boolean;
  served_from: "network" | "not_modified" | "stale_cache" | null;
  entries: number | null;
  /** dns, blocked_address, http_403, http_404, timeout, not_a_feed, network */
  error_kind: string | null;
  error: string | null;
  consecutive_failures: number;
  attempts: { url: string; ua: string; result: string }[];
  /** ETag / Last-Modified validators are stored, so the next pull is a conditional request. */
  conditional: boolean;
}

export interface AutoRunConditions {
  kev_addition: boolean;
  min_cvss: number | null;
  min_sources: number | null;
  client_tech_match: boolean;
}

export interface AutoRunRule {
  id: string;
  name: string;
  enabled: boolean;
  /** OR-ed: any one condition triggers the rule. */
  conditions: AutoRunConditions;
  /** Empty: the clients the threat matches, else the digest workspace. */
  workspace_ids: string[];
  depth: "quick" | "standard" | "deep";
  schedule_utc: string; // "05:30"
  max_runs_per_night: number;
  max_tokens_per_run: number;
  daily_token_ceiling: number;
  created_by: string | null;
  updated_at: string | null;
}

export interface AutoRunStatus {
  tonight: Record<string, { runs: number; tokens: number; research_ids: string[]; paused: string | null; finished_at: string }>;
  last_date: Record<string, string>;
  history: { at: string; rule_id: string; rule_name: string; research_id?: string; tokens?: number; ok?: boolean; cluster?: string; reasons?: string[]; paused?: string; note?: string }[];
  running: boolean;
}

export const FEED_HEALTH: Record<FeedHealth, { label: string; tone: "success" | "warning" | "danger" | "muted" }> = {
  healthy: { label: "Healthy", tone: "success" },
  degraded: { label: "Degraded", tone: "warning" },
  failing: { label: "Failing", tone: "danger" },
  unknown: { label: "Not checked", tone: "muted" },
};
