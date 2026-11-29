/**
 * Threat Radar contract (GET /api/radar, computed in api/app/radar.py).
 *
 * ActiveThreat is stored; ClientThreatMapping is computed per request from each workspace's environment inventory
 * (tech stack + ingested log sources) and from research runs that name the threat's CVEs.
 */
import type { Tone } from "./constants";
import type { HuntPack, SectorRelevance } from "./sectors";
import type { Severity } from "./types";

export type ExploitationStatus = "cisa_kev" | "zero_day" | "active_exploit";
export type ExposureStatus = "exposed" | "not_applicable" | "unverified";
/** unverified: sector-only client (no log inventory), so ThreatLens makes no Ready / Blind spot claim. */
export type HuntReadiness = "ready" | "partial" | "blind_spot" | "unverified";
export type RadarHuntStatus = "not_hunted" | "in_progress" | "clean" | "suspicious";
export type QueryLanguage = "spl" | "kql" | "sigma";

/** One log category a hunt needs: normalized category + specific sourcetypes/event IDs + behavioural indicators. */
export interface TelemetryRequirement {
  id: string;
  category: string;
  label: string;
  required: boolean;
  sourcetypes: string[];
  event_ids: string[];
  fields: string[];
  hunt_indicators: string[];
  fallbacks: { category: string; label: string; note: string }[];
}

export interface ActiveThreat {
  id: string;
  title: string;
  cves: string[];
  severity: Severity;
  exploitation_status: ExploitationStatus[];
  exploited_in_wild: boolean;
  affected_technologies: { tag: string; label: string }[];
  affected_versions: string[];
  attacker_capability: string;
  business_risk: string;
  blast_radius_summary: string;
  attack_vectors: string[];
  fix: string;
  kev_added: string | null;
  kev_due: string | null;
  required_telemetry: TelemetryRequirement[];
  first_seen: string;
  updated_at: string;
}

export interface TechMatch { tag: string; name: string; version: string; assets: string[] }

/** A required telemetry category resolved against one client's sources. */
export interface MappedSource {
  requirement_id: string;
  category: string;
  label: string;
  required: boolean;
  state: "active" | "fallback" | "missing";
  platform: string;
  index: string | null;
  sourcetype: string | null;
  table: string | null;
  /** Ready-to-paste search prefix or table, e.g. index=acme_vmware sourcetype="vmware:vpxd". */
  ref: string | null;
  expected_sourcetypes: string[];
  event_ids: string[];
  fields: { name: string; present: boolean }[];
  hunt_indicators: string[];
  /** For state "fallback": the category used instead, and what it can and cannot see. */
  via: string | null;
  note: string | null;
}

export interface MappedQuery {
  id: string;
  title: string;
  language: QueryLanguage;
  fallback: boolean;
  relies_on: string;
  body: string;
}

export interface MappedHuntRequirements {
  sources: MappedSource[];
  fields: { name: string; present: boolean; source: string }[];
  permissions: string[];
  prerequisites: string[];
  queries: MappedQuery[];
}

export interface ClientThreatMapping {
  workspace_id: string;
  workspace_name: string;
  color: string;
  /** sector: profile only (no client data). inventory: the optional inventory verifies exposure / readiness. */
  mode: "sector" | "inventory";
  sector: SectorRelevance;
  hunt_pack: HuntPack;
  exposure: { status: ExposureStatus; matched: TechMatch[]; reason: string };
  readiness: {
    status: HuntReadiness;
    summary: string;
    missing: { category: string; label: string; expected_sourcetypes: string[]; fallbacks: string[] }[];
    workarounds: { category: string; label: string; via: string; ref: string; note: string }[];
  };
  requirements: MappedHuntRequirements;
  hunt: {
    status: RadarHuntStatus;
    research_id: string | null;
    research_title: string | null;
    research_status: string | null;
    summary: string;
    updated_at: string | null;
  };
  /** Pre-filled seed for Research → New. */
  launch: { seed: string; workspace_ids: string[] };
}

export interface RadarThreat extends ActiveThreat { mappings: ClientThreatMapping[] }

export interface RadarResponse {
  generated_at: string;
  workspaces: { id: string; name: string; color: string; inventory_complete: boolean }[];
  threats: RadarThreat[];
}

export const EXPLOITATION: Record<ExploitationStatus, { label: string; tone: Tone }> = {
  cisa_kev: { label: "CISA KEV", tone: "danger" },
  zero_day: { label: "Zero-day", tone: "critical" },
  active_exploit: { label: "Active exploit", tone: "warning" },
};

export const EXPOSURE: Record<ExposureStatus, { label: string; tone: Tone }> = {
  exposed: { label: "Exposed", tone: "danger" },
  unverified: { label: "Unverified", tone: "warning" },
  not_applicable: { label: "Not applicable", tone: "muted" },
};

export const READINESS: Record<HuntReadiness, { label: string; short: string; tone: Tone }> = {
  ready: { label: "Ready", short: "Ready", tone: "success" },
  partial: { label: "Partial / workaround", short: "Partial", tone: "warning" },
  blind_spot: { label: "Blind spot", short: "Blind spot", tone: "danger" },
  unverified: { label: "Self-check (see prerequisites)", short: "Self-check", tone: "muted" },
};

export const HUNT: Record<RadarHuntStatus, { label: string; tone: Tone }> = {
  not_hunted: { label: "Not hunted", tone: "muted" },
  in_progress: { label: "In progress", tone: "info" },
  clean: { label: "Clean", tone: "success" },
  suspicious: { label: "Suspicious", tone: "danger" },
};

export const LANGUAGE: Record<QueryLanguage, { label: string; platform: string }> = {
  spl: { label: "SPL", platform: "spl" },
  kql: { label: "KQL", platform: "kql_sentinel" },
  sigma: { label: "Sigma", platform: "sigma" },
};

export interface RadarFilters {
  ws: string; // "all" or workspace id
  /** exposed: verified exposed (inventory) OR sector relevance >= 50. */
  exposure: "exposed" | "all";
  readiness: "any" | "ready" | "blind_spot";
  exploitation: "any" | "cisa_kev" | "zero_day";
}

export const isRelevant = (m: ClientThreatMapping) => m.exposure.status === "exposed" || m.sector.score >= 50;

/** Mappings a threat shows under the current filters; a threat with none is hidden. */
export function visibleMappings(t: RadarThreat, f: RadarFilters): ClientThreatMapping[] {
  return t.mappings.filter((m) =>
    (f.ws === "all" || m.workspace_id === f.ws) &&
    (f.exposure === "all" || isRelevant(m)) &&
    (f.readiness === "any" || m.readiness.status === f.readiness),
  );
}

export function threatVisible(t: RadarThreat, f: RadarFilters): boolean {
  if (f.exploitation !== "any" && !t.exploitation_status.includes(f.exploitation)) return false;
  return visibleMappings(t, f).length > 0;
}
