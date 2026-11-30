# ThreatLens briefing: speaker script

**Deck:** `ThreatLens-briefing-2026-11.pptx` (12 slides) · **Presenter:** Anamica Dubey · **Audience:** team & leadership · **Talk time:** about 20 minutes, plus the 5-minute live demo and Q&A.

These talking points are identical to the speaker notes inside the PowerPoint file. Timings are a guide.

| # | Slide | Time |
|---|---|---|
| 1 | ThreatLens: Turning Threat Intelligence into Proof and Action | 0:45 |
| 2 | The problem: every morning starts with 20 tabs and zero client logs | 1:30 |
| 3 | How ThreatLens resolves it: before vs after | 1:30 |
| 4 | Feature spotlight 1: Command Center & Morning Digest | 2:00 |
| 5 | Feature spotlight 2: Sector-First Threat Radar & Zero-Day Fast-Track | 2:00 |
| 6 | Feature spotlight 3: Precision Query Engine & Hunter's Cockpit | 2:00 |
| 7 | Feature spotlight 4: Interactive Attack Lab | 2:00 |
| 8 | Trust, governance & multi-persona delivery | 2:00 |
| 9 | What is pending to make ThreatLens production-ready | 2:00 |
| 10 | Roadmap: what we can build next | 1:30 |
| 11 | Live demo flow & pilot rollout | 1:30 |
| 12 | The ask | 1:00 |

---

## Slide 1: ThreatLens: Turning Threat Intelligence into Proof and Action

*About 0:45*

Good morning, everyone. Thanks for the time.

I want to show you ThreatLens, a workbench I built to turn the threat news we read every morning into client-ready hunts and reports.

The key idea is in the subtitle. ThreatLens works with zero client data. We don't need client logs or their internal inventories. We only need each client's industry sector and which SIEM or EDR tool they use, and from that we deliver sector-specific hunts.

Three numbers to keep in mind as we go: zero client logs needed, twelve query tools supported, and twenty-one vetted publisher feeds behind it.

Over the next twenty minutes: the problem, how ThreatLens solves it, four feature spotlights with real screenshots, how we keep it trustworthy, what is still pending, the roadmap, and a short demo and pilot plan.

---

## Slide 2: The problem: every morning starts with 20 tabs and zero client logs

*About 1:30*

Let me start with why I built this.

Every morning, analysts work through twenty or more security blogs and advisories. Most of them describe the same handful of threats, so we spend a lot of time just finding what's actually new.

Then the manual work starts. We copy IoCs out of articles, defang them, de-duplicate them and check them for false positives. We take one detection idea and rewrite it by hand for every tool: Splunk SPL for one client, Sentinel KQL for another, SentinelOne S1QL for a third. And then we write separate reports for the CISO, the SOC and the IT team, each from a blank page.

On the right is the constraint that makes this harder than it sounds. We do not ingest client data. We don't hold their logs, and we don't hold their internal asset inventories. What we know is each client's industry sector and which SIEM or EDR dialect they run.

Even so, we're expected to deliver hunts that are fast, accurate and actionable, without ever leaking one client's context into another's work. ThreatLens is designed around that constraint, not in spite of it.

---

## Slide 3: How ThreatLens resolves it: before vs after

*About 1:30*

This slide is the whole story on one page: five manual habits on the left, and what ThreatLens replaces each one with on the right.

First, scattered feeds become a clustered Morning Digest. Articles about the same threat are merged into one ranked card, so the team reads a short list instead of dozens of tabs.

Second, generic news becomes a sector-scored Threat Radar. Every threat gets a zero-to-one-hundred relevance score for each client's industry.

Third, manual SPL and KQL rewriting becomes a precision query engine. Each detection is written once as a Sigma rule and translated into twelve tools, including SentinelOne's S1QL 2.0, with a broad and a strict version.

Fourth, passive reading becomes the Attack Lab: an interactive, stage-by-stage walkthrough of how an attack works and how to hunt each stage.

And fifth, blank-page reporting becomes grounded, multi-persona exports. Every statement is cited, a reviewer approves it, and one record exports as a CISO brief, a SOC hunt pack, an IT advisory or STIX.

The next four slides show each of these in the real product.

---

## Slide 4: Feature spotlight 1: Command Center & Morning Digest

*About 2:00*

This is the first screen an analyst or lead sees in the morning: the Command Center, here for Acme Bank in banking.

The four cards across the top are the Morning Operations Pulse. For Acme today: four high-relevance threats for banking, two of them on the CISA Known Exploited list and one zero-day. The overnight digest. Nine items waiting on an analyst: pending hunts, drafts in review and one suspicious finding. And the detection arsenal: 561 compiled rules across twelve tools and 191 active indicators.

Below the dashboard is the Digest. When several publishers cover the same threat, their articles become one card that says "Covered by two sources". In this example, two Rapid7 posts about the same vCenter flaw collapse into a single card, and ThreatLens shows that both Acme Bank and Contoso Energy run vCenter.

Ranking puts what matters first: CISA KEV listings and FIRST EPSS exploit-likelihood scores lift threats to the top.

Last, the ATT&CK coverage heatmap. Every technique we've seen across research, Attack Lab and our query library lights up. Click one and you land on its detection queries. Dashed cells are gaps: techniques we've seen but have no query for yet. Today that's 50 of 59, which is a ready-made backlog for detection engineering.

---

## Slide 5: Feature spotlight 2: Sector-First Threat Radar & Zero-Day Fast-Track

*About 2:00*

Two features that answer leadership's first question: who is exposed, and what do we do right now?

On the left is Threat Radar. This is the Microsoft Outlook zero-click NTLM leak, scored 65 out of 100 for Acme Bank. What I like here is that the score is explained, not a black box. Plus 40 because reporting names banking as a target, zero for actor history, and plus 25 because Outlook is a common attack surface in banking. It even lists the regulatory angle, DORA and PCI DSS. The same threat scores lower for Contoso Energy, because the sector context differs.

None of this needs client telemetry. If a client chooses to share a technology inventory, the Radar uses it to confirm exposure. That is optional and makes it more precise.

On the right is Zero-Day Fast-Track. You type a single CVE, here the Drupal Core flaw, and within seconds you get an action card. It's on CISA KEV, so it's marked Act now. You get the EPSS score, the affected versions, workarounds and compromise-check steps, which clients run the product, and Broad Sweep hunt queries for every tool. That's under a minute from a CVE number to a plan, even before the blogs have caught up.

---

## Slide 6: Feature spotlight 3: Precision Query Engine & Hunter's Cockpit

*About 2:00*

This is where analysts spend most of their time: the Hunter's Cockpit, built on the precision query engine.

On the left is the hunt brief, the source reliability, and a prerequisites checklist. On the right is the query itself. The tabs across the top are the tools: Splunk, Sentinel, CrowdStrike, SentinelOne, QRadar, Elastic, Sigma, Cortex XQL and YARA-L, with Defender XDR and Sumo Logic under More. The chips below show all twelve.

Here we're on SentinelOne, and this is real S1QL 2.0 output, using the 2.0 field names like src.process.image.path and tgt.process.cmdline. ThreatLens actually rejects the old 1.0 syntax.

Three things matter. First, no manual translation: every query comes from one Sigma rule, translated deterministically, so the logic is identical across tools. Second, Broad Sweep versus Strict: broad casts a wide net for estate-wide triage, strict adds exclusions so it's fit for alerting. Third, the gotchas are upfront. Each query card lists the log source it needs, prerequisites like the command-line GPO or Sysmon, and field-mapping notes, and every query is syntax-checked before a hunter copies it.

The cockpit also opens on each client's own tool automatically.

---

## Slide 7: Feature spotlight 4: Interactive Attack Lab

*About 2:00*

The Attack Lab is about closing the knowledge gap, especially for junior analysts facing a brand-new technique.

Each walkthrough breaks an attack into five stages: initial access, execution, persistence, command and control, and impact. The screenshot is the ClickFix fake-CAPTCHA campaign that delivers Stealc and AsyncRAT, on stage two.

For each stage you get three cards. First, what happens and why defences miss it, in plain English with an analogy. Second, what the analyst actually sees: the real process tree, with the giveaways marked. Here it's mshta launching hidden, encoded PowerShell. Third, what the attacker gains, with a before-and-after and the business impact.

Underneath, the hunt query changes with the stage. Each stage has its own detection in all twelve tools, not one generic query for the whole attack.

The library already covers ClickFix, the Drupal Core installer takeover, the Mitel MiCollab chain, partial-encryption ransomware and NFC relay fraud. Anyone can generate a new walkthrough from a CVE, a name or a URL, and leads can verify it for the library.

---

## Slide 8: Trust, governance & multi-persona delivery

*About 2:00*

Speed is only useful if people can trust the output, so this slide is about governance.

First, tiered source verification. Every source is rated with NATO Admiralty-style codes: A1 for official advisories like CISA and vendor PSIRTs, A2 for official databases like NVD, B2 for our vetted publishers, C3 for reputable press, and D4 for unverified OSINT. The banner across the top shows what happens with D4-only intelligence. In this record, 37 indicators came only from a single unverified blog, so they're quarantined from SIEM exports and IoC hunts until someone corroborates them. Only Tier-1 sources can trigger overnight auto-research or Digest alerts.

Second, a human-in-the-loop publish gate. AI drafts are never published blindly. A reviewer has to approve, and any statement without a cited source blocks Publish until it's fixed. Here two unsupported statements are holding the record back. Views, edits and exports are also audit-logged.

Third, persona-tailored delivery. One research record exports as a CISO executive brief, a SOC hunt pack, an IT remediation advisory, or a STIX 2.1 bundle and CSVs for other tools.

---

## Slide 9: What is pending to make ThreatLens production-ready

*About 2:00*

I want to be transparent about what's still needed to unlock ThreatLens fully. There are three items.

One: the Anthropic API key. Today ThreatLens runs in offline mode. It uses deterministic extraction, archetype-based Attack Lab walkthroughs and templated report text. That's reliable and fully auditable, but generic. With the key, we unlock real multi-article synthesis, more nuanced false-positive reasoning, and custom AI-written Attack Lab walkthroughs. Every AI output still goes through the same citation checks and review gate.

Two: search and reputation keys. Without a Brave Search key, discovery uses our vetted feeds, seed URLs and NVD. With it, we get open-web corroboration for breaking zero-days. The OSINT keys, such as VirusTotal, AbuseIPDB, GreyNoise and OTX, turn "not enriched" indicators into automated reputation verdicts.

Three: production deployment. Today this is a local pilot: a development sign-in where you pick your user, a local SQLite database, and one machine. The audit logging is already there. To go live we need company SSO, client-scoped role-based access with strict workspace isolation, and a managed database and hosting.

None of these are rewrites. They're keys, configuration and infrastructure.

---

## Slide 10: Roadmap: what we can build next

*About 1:30*

Looking ahead, here are three phases we could take on next. Each builds on something already in the product.

Phase two is optional telemetry connectors. For clients who want it, we add opt-in, read-only API connectors to Splunk, Sentinel and SentinelOne. A hunter could then run a "safe test search" from the cockpit and have the results land on the research record. It stays strictly opt-in, so the zero-client-data model remains the default. The client profile already has a connector setting.

Phase three is pushing work out to where people already are. One click sends an approved hunt pack to Jira, ServiceNow or Slack. And we expose ThreatLens as an MCP server, so analysts can ask about threats directly from Slack or Claude Desktop. Our STIX, JSON and CSV exports already give us structured data to build on.

Phase four is automation and proving value. Overnight auto-research rules are already shipped and run at 05:30 UTC by default. Next we'd tune them to 6 AM runs on every new CISA KEV entry, and add a dashboard for mean time to hunt and analyst hours saved, so leadership can see the return.

---

## Slide 11: Live demo flow & pilot rollout

*About 1:30*

Here's how I'd like to demo it, and how we'd pilot it.

The demo takes five minutes. We start on the Command Center for Acme Bank. At about the 45-second mark we open a multi-source cluster in the Digest. At a minute and a half, Threat Radar, comparing how the same threat scores for Acme Bank versus Contoso Energy. At two and a half minutes, Zero-Day Fast-Track on the Drupal CVE. At three fifteen, the Hunter's Cockpit: switch to SentinelOne, flip between Broad Sweep and Strict, and copy the query. And we finish by walking the ClickFix attack in the Attack Lab and exporting a CISO brief.

On the right is what I'm asking the team to do this week. Hunters: take one real threat from today's Digest and run it end to end in ThreatLens. Leads: review and publish one record, and compare the time against how you'd normally do it. Everyone: log what was wrong, slow or missing by Friday. Honest feedback is the most valuable thing you can give me at this stage.

---

## Slide 12: The ask

*About 1:00*

So, the ask.

Three things. First, approve a two-week pilot where hunters and leads use ThreatLens on live threats and log their feedback. Second, provision the API keys: Anthropic for full synthesis, Brave Search for open-web corroboration, and the OSINT enrichment services. Third, nominate two pilot clients. All we need is their industry sector and which SIEM or EDR they use. No logs and no inventories.

What's already built: twelve query tools, twenty-one vetted Tier-1 feeds, seven attack archetypes in the Attack Lab, and 161 automated tests behind it.

ThreatLens turns threat intelligence into proof and action. Thank you, and I'm happy to take questions or jump straight into the live demo.

---

## Before you present

- Start the API and web app, sign in as a lead, and open the Command Center for **Acme Bank** in Light theme (most readable on a projector).
- Pre-load the demo pages in tabs: Digest (Last 7 days, Multi-source), Threat Radar (Outlook NTLM leak), Zero-Day Fast-Track, research TR-2026-0142 (Hunts tab) and Attack Lab (ClickFix).
- Screenshots in the deck were captured on 30 November 2026; live numbers in the demo may differ slightly as feeds update.
