"use client";

import { ShieldAlert } from "lucide-react";
import { CODE_META, type CorroborationStatus, type ReliabilityCode } from "@/lib/sources";
import { Badge } from "./badges";

/** NATO Admiralty code badge, e.g. "A1 · Official Advisory". */
export function ReliabilityBadge({ code, label, short }: { code?: ReliabilityCode | string; label?: string; short?: boolean }) {
  if (!code) return null;
  const m = CODE_META[code as ReliabilityCode];
  return (
    <Badge tone={m?.tone ?? "neutral"} mono title={m ? `${code} · ${m.label}: ${m.help}` : code}>
      {short ? code : `${code} · ${label ?? m?.label ?? ""}`}
    </Badge>
  );
}

/** Amber "Single-Source Unverified" banner, shown when a record rests on low-trust (D4 / E5 / F6) sources alone. */
export function CorroborationBanner({ c, className }: { c?: CorroborationStatus | null; className?: string }) {
  if (!c || c.state !== "single_source_unverified") return null;
  const parts = [
    c.quarantined_iocs ? `${c.quarantined_iocs} IoC${c.quarantined_iocs > 1 ? "s" : ""} quarantined from default SIEM exports and IoC hunts` : "",
    c.unverified_claims ? `${c.unverified_claims} claim${c.unverified_claims > 1 ? "s" : ""} backed by a single unverified source` : "",
    !c.tier1_sources ? "no Tier-1, NVD or PSIRT source confirms this research" : "",
  ].filter(Boolean);
  return (
    <div role="status" className={`flex items-start gap-3 rounded-md border px-4 py-3 ${className ?? ""}`}
      style={{ background: "var(--warning-soft)", borderColor: "var(--warning)", color: "var(--text-primary)" }}>
      <ShieldAlert className="mt-0.5 size-5 shrink-0" style={{ color: "var(--warning)" }} />
      <div className="min-w-0 text-body-sm">
        <div className="font-semibold" style={{ color: "var(--warning)" }}>Single-Source Unverified — Verify Before Hunting</div>
        <p className="mt-0.5">{parts.join("; ")}.{" "}
          Sources: {c.codes.join(", ") || "none rated"}. Add a Tier-1 publisher, the NVD entry or the vendor advisory and re-run to lift the quarantine.</p>
      </div>
    </div>
  );
}
