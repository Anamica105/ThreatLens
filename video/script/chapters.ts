/**
 * Single source of truth for the walkthrough: narration (also the captions), the two callout cards per chapter,
 * planned dwell time and the visual beats. Live numbers come from public/facts.json (written by capture/capture.ts).
 */
import facts from "../public/facts.json";

export type Box = { x: number; y: number; w: number; h: number };
/** A visual beat inside a chapter: a 2x still (optional zoom target + highlight), or a motion graphic. */
export type Beat =
  | { kind: "still"; src: string; at: number; zoom?: Box; highlight?: Box; label?: string }
  | { kind: "graphic"; at: number; name: "problem" | "closing" };

export interface Chapter {
  id: string; n: number; title: string; kicker: string;
  /** Planned dwell in seconds; the composition stretches it if the narration audio runs longer. */
  seconds: number;
  narration: string;
  leadership: { headline: string; body: string };
  analyst: { headline: string; body: string };
  beats: Beat[];
}

const f = facts as any;
const b = f.boxes as Record<string, Box>;
/** Zoom regions (CSS px in the 1920x1080 capture) for the step-by-step interaction chapters. */
const FORM: Box = { x: 290, y: 120, w: 1420, h: 430 };
const SWITCHER: Box = { x: 875, y: 500, w: 820, h: 420 };
const DIAGRAM: Box = { x: 830, y: 455, w: 865, h: 625 };
const pct = (x: number | null) => (x == null ? "n/a" : `${(x * 100).toFixed(1)}%`);

export const CHAPTERS: Chapter[] = [
  {
    id: "problem", n: 1, title: "Why we built ThreatLens", kicker: "The problem", seconds: 20,
    narration: "Every morning, security teams read twenty or more overlapping blogs, then rewrite the same hunt queries for every client, usually without access to that client's logs. ThreatLens was built to do that work: it turns threat news into client-ready action, without needing any client telemetry.",
    leadership: { headline: "Hours of reading become minutes of action", body: "No client data is needed to start." },
    analyst: { headline: `${f.feeds.tier1} vetted publishers · ${f.pulse.dialects} query tools`, body: "Threats are mapped to each client's industry sector." },
    beats: [{ kind: "graphic", at: 0, name: "problem" }],
  },
  {
    id: "dashboard", n: 2, title: "Command Center", kicker: "The morning snapshot", seconds: 20,
    narration: "The Command Center is the morning snapshot. Four cards show active threats for each client's sector, the overnight digest, the hunts waiting on an analyst, and the detection library. The ATT&CK heatmap shows which techniques are covered, and which still need a detection.",
    leadership: { headline: "Workload and risk at a glance", body: `${f.pulse.queue} items waiting on an analyst for Acme Bank.` },
    analyst: { headline: `${f.pulse.sector_threats} high-relevance threats for ${f.pulse.sector_label}`, body: `${f.pulse.rules} rules across ${f.pulse.dialects} tools · ${f.pulse.gaps} of ${f.pulse.techniques} techniques still need a query` },
    beats: [
      { kind: "still", src: "shots/dashboard_top.png", at: 0 },
      { kind: "still", src: "shots/dashboard_top.png", at: 5, zoom: b.dash_pulse, highlight: b.dash_pulse, label: "Morning Operations Pulse" },
      { kind: "still", src: "shots/dashboard_heatmap.png", at: 12, zoom: b.dash_heatmap, highlight: b.dash_heatmap, label: "ATT&CK coverage" },
    ],
  },
  {
    id: "digest", n: 3, title: "Clustered Digest", kicker: "One card per threat", seconds: 18,
    narration: "The Digest reads every vetted feed and turns the news into one ranked list of threats. When several publishers cover the same threat, their articles become one card that shows how many sources cover it, and known-exploited threats rise to the top.",
    leadership: { headline: "One list instead of dozens of tabs", body: "Ranked by real-world exploitation." },
    analyst: { headline: `${f.digest.articles} articles → ${f.digest.threats} threats (last 7 days)`, body: `${f.digest.kev} on the CISA Known Exploited list` },
    beats: [
      { kind: "still", src: "shots/digest.png", at: 0 },
      { kind: "still", src: "shots/digest.png", at: 7, zoom: b.digest_count ? { x: 300, y: 160, w: 1460, h: 470 } : undefined, label: "Ranked, de-duplicated threats" },
    ],
  },
  {
    id: "radar", n: 4, title: "Sector-First Threat Radar", kicker: "Who is exposed?", seconds: 20,
    narration: "Threat Radar answers the first question leadership asks: which clients are exposed? Every threat gets a zero-to-one-hundred relevance score for each client's industry, here Acme Bank in banking and Contoso Energy in energy. Analysts get a checklist of the logs they need to hunt it.",
    leadership: { headline: "Exposure per client, with zero client data", body: "Scored from each client's industry sector." },
    analyst: { headline: `${f.radar.cve} · Outlook NTLM leak`, body: `${f.radar.acme.label} ${f.radar.acme.score}/100 · ${f.radar.contoso.label} ${f.radar.contoso.score}/100` },
    beats: [
      { kind: "still", src: "shots/radar_acme.png", at: 0, label: "Acme Bank · Banking" },
      { kind: "still", src: "shots/radar_drawer.png", at: 7, zoom: { x: 1290, y: 60, w: 630, h: 1020 }, highlight: { x: 1305, y: 95, w: 600, h: 260 }, label: "Relevance 0–100 and what to hunt with" },
      { kind: "still", src: "shots/radar_contoso.png", at: 15, label: "Contoso Energy · Energy" },
    ],
  },
  {
    id: "zeroday", n: 5, title: "Zero-Day Fast-Track", kicker: "Breaking vulnerabilities", seconds: 20,
    narration: "When a zero-day breaks before the blogs catch up, Fast-Track checks a single CVE against CISA's exploited list, exploit-likelihood scores and NVD. Within seconds it lists affected versions, workarounds, compromise checks, and the clients that run the product.",
    leadership: { headline: "A response plan in under a minute", body: `Priority: ${f.zeroday.priority === "act_now" ? "Act now" : f.zeroday.priority}${f.zeroday.kev ? " (CISA KEV)" : ""}` },
    analyst: { headline: `${f.zeroday.cve} · Drupal Core`, body: `EPSS ${pct(f.zeroday.epss)} · ${f.zeroday.detections} Broad Sweep detections ready to run` },
    beats: [
      { kind: "still", src: "shots/zd_0_form.png", at: 0, zoom: FORM, label: "⚡ Zero-Day Fast-Track" },
      { kind: "still", src: "shots/zd_1_typing.png", at: 2.2, zoom: FORM },
      { kind: "still", src: "shots/zd_2_typed.png", at: 3.6, zoom: FORM },
      { kind: "still", src: "shots/zd_3_building.png", at: 5.0, zoom: FORM },
      { kind: "still", src: "shots/zd_4_card.png", at: 6.8, zoom: { x: 300, y: 90, w: 1000, h: 340 }, label: "Zero-Day Action Card" },
      { kind: "still", src: "shots/zd_4_card.png", at: 10.6, zoom: { x: 305, y: 770, w: 580, h: 270 }, label: "Client exposure and affected versions" },
      { kind: "still", src: "shots/zd_5_s1.png", at: 14.2, zoom: { x: 880, y: 250, w: 800, h: 400 }, label: "Broad Sweep queries for every tool" },
    ],
  },
  {
    id: "cockpit", n: 6, title: "Hunter's Cockpit", kicker: "12 tools, one click", seconds: 26,
    narration: "The Hunter's Cockpit removes manual query translation. Each detection is written once and translated into Splunk, Sentinel, SentinelOne, CrowdStrike, QRadar, Elastic, Cortex, Google SecOps and Sigma, all checked for syntax errors. A broad sweep casts a wide net for triage; the strict version is ready for alerting. One click copies it.",
    leadership: { headline: "No rewriting queries per client tool", body: "Hours saved on every hunt." },
    analyst: { headline: "SentinelOne S1QL 2.0, ready to paste", body: f.s1ql.length > 92 ? f.s1ql.slice(0, 92) + "…" : f.s1ql },
    beats: [
      { kind: "still", src: "shots/cp_00_overview.png", at: 0, label: "Hunter's Cockpit" },
      ...([["01_Splunk", 3.0], ["02_Sentinel", 5.0], ["03_SentinelOne", 6.6], ["04_CrowdStrike", 8.6], ["05_QRadar", 10.0], ["06_Elastic", 11.4],
        ["07_ESQL", 12.6], ["08_XQL", 13.8], ["09_YARA-L", 15.0], ["10_Sigma", 16.2], ["11_strict", 18.6], ["12_broad", 21.8], ["13_copied", 25.0]] as const)
        .map(([k, t], i) => ({ kind: "still" as const, src: `shots/cp_${k}.png`, at: t, zoom: SWITCHER, label: i === 0 ? "12-tool query switcher" : undefined })),
    ],
  },
  {
    id: "attacklab", n: 7, title: "Attack Lab", kicker: "Learn the attack, then hunt it", seconds: 22,
    narration: "Attack Lab turns a new attack into a visual walkthrough. Click a stage and three cards explain what happens and why defences miss it, what it looks like in real logs, and what the attacker gains. The hunt query changes with each stage, so analysts learn the attack and how to catch it.",
    leadership: { headline: "Faster onboarding for junior analysts", body: "Five stages, explained in plain English." },
    analyst: { headline: `Stage 1: ${f.lab.stage1}`, body: f.lab.title },
    beats: [
      { kind: "still", src: "shots/al_0_overview.png", at: 0, label: "Attack Lab library" },
      ...[1, 2, 3, 4, 5].map((n) => ({ kind: "still" as const, src: `shots/al_${n}_stage.png`, at: 2.5 * n, zoom: DIAGRAM,
        label: `Stage ${n} · ${f.lab.stages[n - 1]}` })),
      { kind: "still", src: "shots/al_6_queries.png", at: 15.5, zoom: b.al_queries, label: "The hunt query for this stage" },
    ],
  },
  {
    id: "trust", n: 8, title: "Source Trust & Review Gate", kicker: "Nothing ships unchecked", seconds: 20,
    narration: "Nothing reaches a client unchecked. Every source is rated, from official advisories to unverified blogs, and indicators reported only by unverified sources are held back from exports. A reviewer must approve, and statements without a cited source block publishing until they are fixed.",
    leadership: { headline: "AI drafts are checked by a person", body: "Unsupported statements block publishing." },
    analyst: { headline: "A1 Official · B2 Vetted · D4 quarantined", body: "Single-source IoCs stay out of SIEM exports." },
    beats: [
      { kind: "still", src: "shots/sources.png", at: 0, zoom: b.sources_s1 ? { x: 300, y: 380, w: 1460, h: 560 } : undefined, highlight: b.sources_s1, label: "Every source rated" },
      { kind: "still", src: "shots/quarantine.png", at: 7, highlight: b.quarantine_banner, label: "Unverified intel quarantined" },
      { kind: "still", src: "shots/review_gate.png", at: 13, zoom: { x: 300, y: 100, w: 1460, h: 440 }, highlight: { x: 296, y: 376, w: 1392, h: 122 }, label: "Reviewer publish gate" },
    ],
  },
  {
    id: "exports", n: 9, title: "Exports & Libraries", kicker: "Every audience", seconds: 21,
    narration: "One research record becomes the right document for every audience: an executive brief for the CISO, a hunt pack for the SOC, a remediation advisory for IT, or STIX for other security tools. Actor dossiers keep what the team learns across campaigns.",
    leadership: { headline: "One click, three audiences", body: "CISO brief · SOC hunt pack · IT advisory" },
    analyst: { headline: "STIX 2.1 bundle, IoC and query CSVs", body: "Dossiers track techniques across campaigns." },
    beats: [
      { kind: "still", src: "shots/exports.png", at: 0, zoom: { x: 1080, y: 300, w: 820, h: 470 }, highlight: b.export_menu, label: "Persona exports" },
      { kind: "still", src: "shots/dossier.png", at: 9, label: "Threat actor dossier" },
    ],
  },
  {
    id: "closing", n: 10, title: "One record. Every client. Every audience.", kicker: "ThreatLens", seconds: 18,
    narration: "ThreatLens: one sourced record, mapped to every client's sector, ready for every audience. It runs today without client data. Add an Anthropic API key for full AI synthesis, with telemetry connectors planned next.",
    leadership: { headline: "Runs today without client data", body: "Sector-first, source-verified, human-reviewed." },
    analyst: { headline: "ANTHROPIC_API_KEY unlocks AI synthesis", body: "Telemetry connectors are planned next." },
    beats: [{ kind: "graphic", at: 0, name: "closing" }],
  },
];

export const FPS = 30;
export const TITLE_CARD_SECONDS = 1.6;
/** Narration starts this long into a chapter (while the title card fades) and the chapter holds this long after it ends. */
export const LEAD_SECONDS = 1.2;
export const TAIL_SECONDS = 0.6;
