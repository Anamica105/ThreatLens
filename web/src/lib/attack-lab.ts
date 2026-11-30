import type { Detection } from "./dialects";
/** Attack Lab v2 contract (GET /api/attack-lab, /api/attack-lab/{slug}; api/app/attack_lab*.py). */
import type { IndustrySector } from "./sectors";
import type { Severity } from "./types";

export type LifecycleStage = "initial_access" | "execution_evasion" | "persistence_privesc" | "c2_lateral" | "impact_exfil";
export type NodeKind = "attacker" | "browser" | "email" | "endpoint" | "server" | "edge_device" | "identity" | "database" | "cloud" | "mobile" | "exfil";
export type Boundary = "attacker_infra" | "user_device" | "internal_network" | "external";

export interface DiagramNode {
  id: string; kind: NodeKind; boundary: Boundary; label: string;
  stage?: 1 | 2 | 3 | 4 | 5 | null; action?: string | null; techniques: string[];
  col: number; // left-to-right order; rows come from the boundary lane
}
export interface DiagramEdge { id: string; from: string; to: string; stage: 1 | 2 | 3 | 4 | 5; label?: string; style: "attack" | "data" | "c2" }
export interface AttackDiagram { nodes: DiagramNode[]; edges: DiagramEdge[] }

/** Red "malicious flag" callout pinned to an exact substring of a mockup. target: url | body | header:<name> | line:<i> | <process node id> */
export interface Flag { target: string; match: string; why: string }

export type VisualMockup =
  | { kind: "browser"; url: string; url_flag?: string; url_why?: string; title: string; body: { type: "captcha" | "login" | "download" | "error" | "page"; heading: string; lines: string[]; button?: string } }
  | { kind: "email"; from: string; subject: string; body: string[]; link?: string; flags: Flag[] }
  | { kind: "mobile"; app: string; screen: { heading: string; lines: string[]; button?: string }; flags: Flag[] }
  | { kind: "process_tree"; nodes: { id: string; image: string; cmd?: string; parent?: string; user?: string; malicious?: boolean }[]; flags: Flag[] }
  | { kind: "http_request"; method: string; url: string; headers: [string, string][]; body?: string; flags: Flag[] }
  | { kind: "log"; source: string; lines: string[]; flags: Flag[] }
  | { kind: "file_tree"; root: string; entries: { path: string; note?: string; malicious?: boolean }[] }
  | { kind: "network"; flows: { src: string; dst: string; port: number; proto: string; bytes?: string; malicious?: boolean }[] };

export interface AttackStage {
  stage: LifecycleStage; label: string; techniques: { id: string; name: string }[];
  concept: { analogy: string; points: string[]; blind_spot: string; prime_sectors: IndustrySector[] };   // Card 1
  visual: VisualMockup[];                                                                             // Card 2
  impact: { before: string; after: string; gains: string[]; business: string };                     // Card 3
  telemetry: { source: string; event_id?: string; line: string }[];
  hunt_hints: string[];
  /** Stage-scoped detections (api/app/attack_lab_detections.py), 12 dialects x Broad / Strict. */
  detections?: Detection[];
  /** Why no SIEM query applies (phones, IdP sign-in logs). */
  detection_note?: string | null;
}

export interface Generation {
  query: string; mode?: "llm" | "template"; template?: string; state: "pending" | "ready" | "failed";
  sources?: { title: string; url: string }[]; research_id?: string | null; created_by?: string | null; created_at?: string; note?: string | null;
}

export interface AttackLabSummary {
  slug: string; title: string; summary: string; cves: string[]; sectors: IndustrySector[]; severity: Severity;
  first_seen?: string; status: string; techniques: string[];
  origin: "curated" | "generated"; verified: boolean; state: "pending" | "ready" | "failed"; error?: string | null;
  generation: Generation | null;
}

export interface AttackLabEntry extends AttackLabSummary {
  archetype: string; archetype_label: string;
  actors: string[]; malware: string[]; technologies: string[];
  references: { title: string; url: string }[];
  diagram: AttackDiagram;
  stages: AttackStage[];
  radar_threat_id: string | null;
  verified_by?: string | null;
}
