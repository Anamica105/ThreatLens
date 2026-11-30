# ThreatLens pitch: outline and 10-minute script

Spoken text is about 1,100 words. At a calm 120 words a minute, with the pauses and cues, it runs 10:00. Text in [brackets] is for you, not the audience.

| Slide | Title | Time | Finish by |
|---|---|---|---|
| 1 | ThreatLens | 0:35 | 0:35 |
| 2 | One headline becomes a morning of manual work | 0:55 | 1:30 |
| 3 | ThreatLens turns a threat into proof and action | 0:50 | 2:20 |
| 4 | Ten stages, and you can watch every one | 1:00 | 3:20 |
| 5 | Three ways in, including one while you sleep | 0:55 | 4:15 |
| 6 | Every claim shows where it came from | 0:50 | 5:05 |
| 7 | One detection, in each client's own language | 0:55 | 6:00 |
| 8 | Clean indicators and real-world CVE risk | 0:45 | 6:45 |
| 9 | Nothing unsourced gets published | 1:00 | 7:45 |
| 10 | Simple to run, safe to connect | 0:50 | 8:35 |
| 11 | Next: from research to continuous defence | 0:50 | 9:25 |
| 12 | Faster answers. Proof you can show | 0:35 | 10:00 |

## Slide 1: ThreatLens

**Visual layout.** Full-bleed dark violet. Product name very large, with the client question beneath it. Along the bottom, five linked pills show the journey from headline to client report. No screenshot: let the question land.

**On the slide**

- “We just read about it. Are our clients exposed?”
- Autonomous threat research for teams that defend many clients
- Headline → Evidence → Technique → Hunt query → Client report

**Say** (finish by 0:35)

> *[STAGE: Stand still. Wait for silence before the first word.]*
>
> Every security team knows this moment. A headline breaks: a new zero-day, actively exploited. Minutes later a client calls with one question. “Does this affect us?”
>
> *[STAGE: Pause two seconds.]*
>
> Too often, the honest answer is, “Give us until this afternoon.” Attackers don't wait for the afternoon.
>
> We built ThreatLens so that one question gets a sourced, client-specific answer in minutes.

## Slide 2: One headline becomes a morning of manual work

**Visual layout.** Left third: dark panel with the repeated question. Right two thirds: five numbered pain rows, each a bold word and a short consequence. No screenshot.

**On the slide**

- Scattered: advisories across a dozen blogs, feeds and inboxes
- Slow: 5–15 articles that repeat and contradict each other
- Untraceable: summaries lose the link to the evidence
- Fragmented: every client runs a different SIEM or EDR
- Repeated: last month's research sits in someone's notes

**Say** (finish by 1:30)

> Here is the job we set out to fix. A team defending several clients answers the same question again and again: does this threat affect them, and how do we check?
>
> By hand, that means reading five to fifteen articles that repeat and contradict each other. Then mapping attacker behaviour. Then writing detections, once in Splunk, again in Sentinel, again in CrowdStrike, with different field names every time.
>
> *[CUE: Point to row 3, Untraceable.]*
>
> But this is the one that really hurts. By the time a report reaches the client, nobody can say which source a claim came from. So reviewers can't check it, and clients can't fully trust it. The bottleneck is not talent. It's manual assembly.

## Slide 3: ThreatLens turns a threat into proof and action

**Visual layout.** Native comparison table, Manual today against With ThreatLens, five rows, with the ThreatLens column in violet. No screenshot.

**On the slide**

- Find: open 20 tabs → 19 allow-listed publishers checked for you
- Understand: copy notes → one sourced research record
- Detect: rewrite per client → Sigma plus 9 query languages, field-mapped
- Trust: “I read it somewhere” → evidence-linked, with a publish gate
- Deliver: reformat each time → 8 export formats from one record

**Say** (finish by 2:20)

> ThreatLens is a threat research workbench. You give it a headline, a CVE, an actor, a URL or a forwarded email. You choose which clients matter.
>
> It finds the reporting, reads it, and builds one research record. It maps behaviour to MITRE ATT&CK, writes hunt queries, enriches the indicators, and prepares the client report.
>
> *[CUE: Sweep down the right-hand column.]*
>
> And this is not a chatbot that hands you a paragraph. Every technique, indicator and query carries its source with it. That is the difference between an answer and evidence. The hunter stays in charge. ThreatLens removes the assembly work.

## Slide 4: Ten stages, and you can watch every one

**Visual layout.** Top: ten pipeline stages as chips, with stage 8 marked as parallel. Bottom left: screenshot 4A. Bottom right: three measured results from a logged run.

**On the slide**

- Under 1 minute from live article to draft
- 118 unique indicators, 8 ATT&CK techniques
- 15 hunt queries in 4 formats, 0 failed lint
- Retry any stage; time and token budget per run

**Screenshot 4A (in the deck).** BlueMoon Exploit Kit run in progress, stage 9 of 10. Markers: (1) Run budget meter; (2) Ten stages with timings; (3) Live log.

**Say** (finish by 3:20)

> This is the engine: ten stages, each visible and each saved.
>
> *[CUE: Point to marker 2 and run down the stage list, then marker 1.]*
>
> This is a real run in progress. Every stage shows its timing and its log. If one fails, you retry that stage, not the whole run. And every run has a time and token budget, so you always see what it costs.
>
> *[CUE: Move to the numbers.]*
>
> These numbers are measured, not estimated. We have run this live Proofpoint article twice, and both runs took under a minute. This one produced one hundred and eighteen unique indicators, eight techniques and fifteen hunt queries, with none failing lint. It used our offline engine, with no AI model at all. Claude agents add the deeper narrative and detection reasoning.

## Slide 5: Three ways in, including one while you sleep

**Visual layout.** Two equal screenshots side by side, New research on the left and the digest on the right. Three-card strip beneath: Paste, Forward, Wake up.

**On the slide**

- Paste a headline, CVE, actor or URL; duplicate check first
- Forward a vendor email; links, CVEs and client routing extracted
- Wake up to a ranked digest with hunt queries included

**Screenshot 5A (in the deck).** New research form with a live Unit 42 headline and URL. Markers: (1) Threat seed; (2) CVE detected; (3) Client workspace.

**Screenshot 5B (in the deck).** Daily digest preview built from live feeds on 25 Nov 2026. Markers: (1) Why it ranked; (2) One-click Start research.

**Say** (finish by 4:15)

> Research starts three ways. Paste a seed, and ThreatLens first checks whether you already have research on it.
>
> *[CUE: Point to 5A marker 2, the CVE it detected.]*
>
> Forward a vendor email, and it unwraps the links, spots the CVEs and actors, and suggests the right client.
>
> *[CUE: Point to 5B, or switch to the live digest tab you loaded earlier.]*
>
> The third way is my favourite: the daily digest. This preview was built from live vendor feeds. Articles about the same threat merge into one item, and each item tells you why it ranked. Switch on the schedule, and the top threats are researched before the email goes out. Your team starts the day with answers instead of twenty open tabs.

## Slide 6: Every claim shows where it came from

**Visual layout.** Two equal screenshots side by side, Research path on the left and Sources on the right. Three short takeaways beneath.

**On the slide**

- Trace any detection back to the article behind it
- Conflicts between sources are flagged, not hidden
- Nine views: Report, Path, Tree, List, Study, Hunts, IoCs, Sources, Activity

**Screenshot 6A (in the deck).** ToolShell, Research path tab. Markers: (1) Sources; (2) Attack behaviours; (3) Detections.

**Screenshot 6B (in the deck).** ToolShell, Sources tab. Markers: (1) “Sources disagree” panel; (2) Publisher reliability (B2).

**Say** (finish by 5:05)

> Now, trust. This is our ToolShell reference record, curated from five public reports, including Microsoft, Unit 42 and CISA.
>
> *[CUE: 6A. Trace markers 1, 2 and 3 from left to right.]*
>
> Read it left to right. Sources lead to behaviours, behaviours to detection opportunities, and those to queries. Pick any query and walk straight back to the article that justifies it.
>
> *[CUE: 6B marker 1, the amber panel.]*
>
> And look here. Two sources disagreed about which CVE was exploited first. A summary would quietly choose one. ThreatLens shows the disagreement, the dates, and how it was resolved. That is how you earn a client's trust.

## Slide 7: One detection, in each client's own language

**Visual layout.** Large screenshot on the right, about 60% of the slide. Short bullets on the left, with the platform names beneath.

**On the slide**

- Sigma first, then 9 query languages
- Each client's index and field names applied
- Linted before it reaches a hunter
- Coverage gaps flagged per client

**Screenshot 7A (in the deck).** ToolShell, Hunts tab, mapped for Contoso Energy. Markers: (1) Mapped for Contoso Energy; (2) Source trail; (3) Copy mapped.

**Say** (finish by 6:00)

> This is where the hours disappear. Each detection is written as Sigma, then translated for up to nine query languages, from Splunk and Sentinel to CrowdStrike and QRadar.
>
> *[CUE: Marker 1, Mapped for Contoso Energy.]*
>
> But translation alone is not enough. Look at the query. It says “index equals contoso I-I-S”. That is this client's own index, not a generic placeholder. Switch to another client, and the mapping changes with you.
>
> *[CUE: Marker 3, Copy mapped. Click it if you are live.]*
>
> One click, and it's ready to paste. And if a client doesn't collect the logs a hunt needs, ThreatLens says so up front. Because a hunt that can't see the attack gives you false comfort.

## Slide 8: Clean indicators and real-world CVE risk

**Visual layout.** Mirror of slide 7: large screenshot on the left, bullets on the right, to vary the rhythm.

**On the slide**

- Refanged, de-duplicated, filtered
- 7 OSINT integrations inform the verdict
- NVD + CISA KEV + EPSS rank CVE risk
- Mark a false positive; hunts regenerate

**Screenshot 8A (in the deck).** BlueMoon, IoCs tab, after two false positives were marked. Markers: (1) Verdict; (2) Source trail; (3) 2 false positives hidden from hunts.

**Say** (finish by 6:45)

> Indicators are noisy, so ThreatLens cleans them. It normalises, removes duplicates, filters known-good values, and checks reputation through seven OSINT integrations, including VirusTotal and GreyNoise.
>
> *[CUE: Marker 3. Two legitimate lookup services were marked and hidden here.]*
>
> Spot a legitimate service? Mark it as a false positive, and the hunt queries regenerate without it.
>
> For vulnerabilities, we go beyond CVSS. CISA's known-exploited list and EPSS show what attackers actually use. And only public indicators and CVE IDs go to these services. Client names never do.

## Slide 9: Nothing unsourced gets published

**Visual layout.** Two equal screenshots side by side, review header on the left and dashboard on the right. Export format chips beneath.

**On the slide**

- Publish gate blocks unsourced claims
- Versions, diffs, comments and audit trail
- Eight exports: PDF, email HTML, .eml, 2-slide PPTX, JSON, STIX 2.1, IoC CSV, query CSV

**Screenshot 9A (in the deck).** BlueMoon, Activity tab, signed in as a reviewer, export menu open. Markers: (1) Grounding gate result; (2) Export menu; (3) Publish: reviewers only.

**Screenshot 9B (in the deck).** Dashboard, last quarter. Markers: (1) KPIs; (2) ATT&CK coverage.

**Say** (finish by 7:45)

> Automation without control is a liability, so a person always publishes.
>
> *[CUE: 9A marker 1, the green Grounding checks pass chip.]*
>
> This is the publish gate. If a claim cites no source, or an ATT&CK quote doesn't match its stored article, publishing is blocked until a person takes responsibility for it. Every save is a version, and views, edits and exports are audited.
>
> *[CUE: 9A marker 3, Publish, then marker 2, the export menu.]*
>
> Then one record becomes whatever each audience needs. A branded PDF for the client. A two-slide briefing for management. STIX for the threat platform. And TLP RED content is never emailed.
>
> *[CUE: 9B, sweep across the KPI row.]*
>
> Leaders see it all together: volume, findings per client, and ATT&CK coverage. And every run feeds a searchable library, so the same research isn't done twice.

## Slide 10: Simple to run, safe to connect

**Visual layout.** Left: native seven-row requirements table. Right: screenshot 10A with the System status cards, and a security note beneath.

**On the slide**

- Runtime: Python 3.12, Node 20+, Chromium; or Docker with PostgreSQL 16
- Network: outbound HTTPS to publishers, NVD, CISA, FIRST, MITRE
- AI: Anthropic API key (without it: offline heuristics)
- Discovery: Brave Search key (without it: seed URLs and feeds)
- Reputation: up to 7 OSINT keys (without them: vendor context only)
- Daily digest: SMTP and scheduler (without SMTP: saved as .eml)
- Access: SSO proxy and four roles

**Screenshot 10A (in the deck).** Settings, System, after ATT&CK sync. Markers: (1) LLM agents; (2) Web search; (3) ATT&CK sync.

**Say** (finish by 8:35)

> What does it take to run? Less than you would expect. A Python API, a web front end, and headless Chromium for PDFs and script-heavy articles. It starts on one machine, or with Docker and PostgreSQL.
>
> To stay live, it needs outbound HTTPS and API keys. Each key adds capability, and if one is missing, ThreatLens falls back to what it has.
>
> *[CUE: Point to 10A, the status cards.]*
>
> This screen shows what is connected. The run you saw used no paid keys at all. For production, put it behind your single sign-on proxy.
>
> And because it reads the open internet, it's built defensively. Articles are treated as data, never as instructions. Internal addresses are blocked. Stored keys are encrypted.

## Slide 11: Next: from research to continuous defence

**Visual layout.** Five roadmap cards in one row. Each has a name, what it does, and Builds on, the piece already in the code. No screenshot.

**On the slide**

- Threat watchlists: follow an actor or CVE, research starts itself
- One-click hunt: run mapped queries, results log themselves
- Detection lab: replay telemetry, prove a query fires
- Live exposure score: asset and scanner data per client
- Ask ThreatLens: cited answers from all past research

**Say** (finish by 9:25)

> Now, where we go next. Every idea here extends something already in the code.
>
> Watchlists: follow an actor or a CVE, and research starts by itself when something changes.
>
> *[CUE: Slow down on card 2.]*
>
> One-click hunt is the game changer. Queries run directly in the client's SIEM or EDR, read-only, and the result logs itself. Research becomes an answer.
>
> The detection lab replays sample attack telemetry, so a query is proven before it ships. Live exposure scoring shows which client is at risk first. And Ask ThreatLens answers questions from your own research, with citations.
>
> That moves ThreatLens from a tool you open to a system that watches your back.

## Slide 12: Faster answers. Proof you can show

**Visual layout.** Dark closing slide. Three columns, ROI, Usability and Scalability, with one line of proof each. The closing sentence large beneath.

**On the slide**

- ROI: under 1 minute measured, live article to draft with 15 queries
- Usability: one record, nine views, eight exports
- Scalability: research once, hunt for every client
- Engineering proof: 91 automated tests passing

**Say** (finish by 10:00)

> So why ThreatLens? Return on investment: research once, reuse it for every client.
>
> Usability: one record, nine ways to see it, eight ways to deliver it, and a human in control.
>
> Scalability: add a client and their mappings, and your next threat already speaks their language.
>
> *[STAGE: Step forward. Slow down.]*
>
> The next time a client calls and asks, “Does this affect us?”, imagine answering with evidence, in minutes. That is ThreatLens. Thank you.

## Before you go live

1. **Add the AI key.** Put `ANTHROPIC_API_KEY` in `api/.env` and restart the API. Only you can do this. Until then the app says "Offline mode", and summaries read like raw article text. The deck is honest about this on slide 4.
2. **Add OSINT keys** (Settings → OSINT API keys, as S. Kapoor, the lead), then enrich the BlueMoon indicators. Slide 8's Reputation column says "Not enriched" until you do. Re-capture that slide if you add them.
3. **Use Contoso Energy for the live hunt demo.** It has the mapped index and the Suspicious result.
4. **Always paste a seed URL in a live run.** With no URL and no Brave key, a run can stop at Source discovery (this happened in TR-2026-0143).
5. **Archive TR-2026-0143** before you show the Research page. It has a red Failed chip.
6. **Click Settings → System → Sync now.** The screenshots show the result: ATT&CK v20.1 with 706 techniques. Your own database still has the bundled 104.
7. **Load the digest preview tab before you start.** It takes about 15 seconds, and says "Not researched automatically" because a preview never runs research.

To replace a screenshot, right-click it and choose Change Picture. Capture at 1440 × 900 so the markers still line up.

## What you can and cannot claim

| Claim | Status |
|---|---|
| Under 1 minute, 118 indicators, 8 techniques, 15 queries, 0 failed lint | **Measured.** 25 s on 25 Nov 2026 (the screenshot, run on a copy of your database), 45 s on 29 Sep 2026 (TR-2026-0145, in your database). Same live Proofpoint article, offline engine. The September run shows 9 techniques because it used the older bundled ATT&CK list |
| 91 tests passing | **Verified** on 25 Nov 2026 |
| "A morning of manual work" | **Your team's experience**, from the README. It has not been timed. Time one manual run if you can, and quote that |
| 19 publishers | **True.** All 19 have a feed address. On 25 Nov 2026, 16 returned dated articles. CISA and Sophos refused our request, and Trend Micro was blocked by the app's address check. Do not say "19 live feeds" or "we pull CISA advisories live". The CISA known-exploited list (KEV) did answer |
| ToolShell record | **Reference data curated from five public reports**, not pipeline output. Its "7 min 42 s" activity line is sample data, so never quote it |
| Dashboard numbers, including 24 h median time to publish | **Mostly demo data.** Show the screen, not the numbers |
| Ten formats | Sigma plus nine query languages. pySigma backends cover SPL, both KQL types and ES\|QL; a built-in translator or the AI covers the rest |
| Publish gate | Blocks missing or unknown sources, ATT&CK quotes that don't match stored articles, and disputed conflicts. A human edit or approval turns most blocks into warnings. Drafts can still be exported, so say "published", not "sent" |
| Single sign-on | Works through an OIDC proxy. Native OIDC is not built yet |
| Budgets | Warn at 80%. They only stop a run when `BUDGET_ENFORCE` is on |

## Likely judge questions

**What if the AI invents something?** Every item must cite a source in the record, and ATT&CK quotes are checked against the stored article text. Technique IDs are validated against the ATT&CK catalogue. Anything that fails blocks publishing until a person takes responsibility for it.

**What if a malicious article tries to manipulate the AI?** Article text is passed as tagged, untrusted data, and the model is told never to follow instructions in it. The fetcher never logs in or submits forms, and it refuses internal addresses, including on redirects.

**Does client data leave the building?** OSINT and CVE lookups send only public indicators and CVE IDs. Seeds and public article text do go to the AI provider when the key is set, so do not paste client-confidential text as a seed.

**How is this different from a chatbot?** A chatbot gives you text. ThreatLens gives you a versioned record, client-mapped queries, coverage gaps, a review gate and export formats, all traceable to source.

**What does it cost to run?** Each depth has a token budget: 250,000 for quick, 600,000 for standard and 1.2 million for deep. Time budgets are 5, 10 and 20 minutes. They are targets you can turn into hard limits.

**How does it scale?** Today it is a single API process with two parallel runs, which suits one team. The run function is already a standalone task entry point, so moving to a job queue for several servers is the planned next step.

**What broke while you were building it?** Vendor feeds move or block clients. The pipeline logs the failure and carries on with the rest. Feed-health monitoring is a natural next addition.
