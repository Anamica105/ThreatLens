/** Attack Lab contract (GET /api/attack-lab, /api/attack-lab/{slug}; api/app/attack_lab.py). */
import type { IndustrySector } from "./sectors";
import type { Severity } from "./types";

export type LifecycleStage = "initial_access" | "execution_evasion" | "persistence_privesc" | "c2_lateral" | "impact_exfil";

export interface AttackStage {
  stage: LifecycleStage;
  label: string;
  techniques: { id: string; name: string }[];
  theory: { how: string; why_missed: string; prime_sectors: IndustrySector[] };
  practical: {
    /** Sanitized: defanged hosts, documentation IP ranges, truncated payloads, redacted shells. */
    artifacts: { kind: "lure" | "http" | "command" | "file"; title: string; content: string }[];
    telemetry: { source: "sysmon" | "security" | "web" | "proxy" | "edr"; event_id?: string; line: string }[];
  };
  hunt_hints: string[];
}

export interface AttackLabSummary {
  slug: string; title: string; summary: string; cves: string[]; sectors: IndustrySector[];
  severity: Severity; first_seen: string; status: string; techniques: string[];
}

export interface AttackLabEntry extends AttackLabSummary {
  references: { title: string; url: string }[];
  technologies: string[];
  actors: string[];
  stages: AttackStage[];
  hunt_queries: { category: string; language: "spl" | "kql" | "sigma" | "aql"; title: string; body: string }[];
  /** Set once the entry has been operationalized into Threat Radar. */
  radar_threat_id: string | null;
}
