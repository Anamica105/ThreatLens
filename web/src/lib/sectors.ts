/**
 * Sector-first client model (api/app/sectors.py). A client workspace needs only a name, sector, region and preferred
 * query dialect; every threat gets a 0–100 Sector Relevance Score and a self-service hunt pack. An inventory
 * (Settings → Clients → Optional inventory) still upgrades Threat Radar to verified exposure / readiness.
 */

export type IndustrySector = "banking_finance" | "energy_utilities" | "healthcare" | "technology_saas" | "government" | "retail";
export type QueryDialect = "spl" | "kql" | "sigma" | "aql";

/** Reserved for live client log ingestion in a later phase. Always null today; nothing reads client telemetry. */
export interface TelemetryConnector { kind: "splunk" | "sentinel" | "qradar" | "elastic"; status: "disabled"; config: Record<string, never> }

export interface ClientProfile {
  sector: IndustrySector | null;
  region: string | null;
  dialect: QueryDialect | null;
  telemetry_connector?: TelemetryConnector | null;
}

export interface SectorProfile {
  id: IndustrySector;
  label: string;
  actors: { name: string; aliases: string[]; kind: "apt" | "ransomware" | "ecrime"; weight: 1 | 2 | 3 }[];
  technologies: { tag: string; label: string; surface: "edge" | "identity" | "email" | "endpoint" | "ot" | "saas" | "web" }[];
  impact_drivers: { regulation: string; note: string }[];
}

export interface SectorRelevance {
  sector: IndustrySector | null;
  sector_label?: string;
  score: number; // 0–100
  band: "critical" | "high" | "moderate" | "low";
  factors: { kind: "explicit_targeting" | "actor_history" | "technology"; points: number; evidence: string }[];
  note?: string;
}

export interface HuntPack {
  dialect: QueryDialect;
  rationale: string; // (1) sector impact rationale
  prerequisites: {   // (2) environment prerequisites checklist
    kind: "technology" | "log_source"; verify: string; log_source: string; placeholder: string; required: boolean; detail: string;
  }[];
  queries: {         // (3) dialect-mapped queries with generic placeholders (index=<your_web_index>)
    id: string; dialect: QueryDialect; title: string; fallback: boolean; relies_on: string; body: string;
    lint: { severity: "error" | "warning"; message: string }[];
  }[];
}

export const SECTOR_LABEL: Record<IndustrySector, string> = {
  banking_finance: "Banking & Finance", energy_utilities: "Energy & Utilities", healthcare: "Healthcare",
  technology_saas: "Technology / SaaS", government: "Government", retail: "Retail",
};
export const DIALECT_LABEL: Record<QueryDialect, string> = { spl: "SPL", kql: "KQL", sigma: "Sigma", aql: "QRadar AQL" };
export const BAND: Record<SectorRelevance["band"], { label: string; tone: "critical" | "danger" | "warning" | "muted" }> = {
  critical: { label: "Critical", tone: "critical" }, high: { label: "High", tone: "danger" },
  moderate: { label: "Moderate", tone: "warning" }, low: { label: "Low", tone: "muted" },
};
