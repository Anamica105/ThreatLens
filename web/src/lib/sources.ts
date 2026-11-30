/** Tiered source verification (api/app/source_registry.py, api/app/corroboration.py). */
import type { Tone } from "./constants";

export type SourceReliabilityTier = "tier1_verified" | "tier2_discovered";
/** NATO Admiralty code: source reliability letter + information credibility digit. */
export type ReliabilityCode = "A1" | "A2" | "B2" | "C3" | "D4" | "E5" | "F6";
export type SourceKind = "vetted_feed" | "kev" | "psirt" | "nvd" | "github_advisory" | "open_web" | "seed" | "recorded";
export type CorroborationState = "corroborated" | "single_source_unverified";

export interface SourceReliability { tier: SourceReliabilityTier; code: ReliabilityCode; code_label: string; source_kind: SourceKind }

export interface CorroborationStatus {
  state: CorroborationState; codes: ReliabilityCode[]; tier1_sources: number; quarantined_iocs: number; unverified_claims: number;
}

export interface IocCorroboration { state: "corroborated" | "unverified" | "single_source_unverified"; codes: ReliabilityCode[] }

export interface FeedHealthLite {
  vendor_id: string; status: "healthy" | "degraded" | "failing" | "unknown"; last_success: string | null; entries: number | null;
  error_kind: string | null; error: string | null; url_used: string | null; used_fallback: boolean;
}

export interface FeedSource {
  id: string; name: string; url: string; kind: "rss" | "kev_json"; domains: string[]; feed_fallbacks: string[];
  tier: SourceReliabilityTier; code: ReliabilityCode; label: string; enabled: boolean; builtin: boolean; can_trigger_autorun: boolean;
  added_by: string | null; promoted_by: string | null; promoted_at: string | null; health: FeedHealthLite | null;
}

export const CODE_META: Record<ReliabilityCode, { label: string; tone: Tone; help: string }> = {
  A1: { label: "Official Advisory", tone: "success", help: "Government advisory, CISA KEV or vendor PSIRT bulletin." },
  A2: { label: "Official Database", tone: "success", help: "NVD, CVE.org or a GitHub Security Advisory." },
  B2: { label: "Vetted Publisher", tone: "info", help: "A Tier-1 research publisher reviewed by the team." },
  C3: { label: "Reputable Secondary", tone: "neutral", help: "Established security press: reporting, not primary research." },
  D4: { label: "Unverified OSINT", tone: "warning", help: "Blog, repository, social or paste site. Corroborate before hunting." },
  E5: { label: "Unreliable", tone: "danger", help: "A source with a poor track record." },
  F6: { label: "Cannot be judged", tone: "muted", help: "Analyst seed text or a source with no basis for a rating." },
};

export const TIER_LABEL: Record<SourceReliabilityTier, string> = { tier1_verified: "Tier 1 · Verified Publisher", tier2_discovered: "Tier 2 · Discovered" };
