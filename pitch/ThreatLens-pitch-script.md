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

- 45 s from live article to draft
- 118 unique indicators, 9 ATT&CK techniques
- 15 hunt queries in 4 formats, 0 failed lint
- Retry any stage; time and token budget per run

**Screenshot 4A.** Research → New research → Start research. Capture mid-run (the page moves on about 1.5 s after it finishes). Highlight: (1) Progress and run budget meter; (2) Ten stages with timings; (3) Live log.

**Say** (finish by 3:20)

> This is the engine: ten stages, each visible and each saved.
>
> *[CUE: Point to marker 1, then run down the stage list at marker 2.]*
>
> On screen is a run in progress. Every stage shows its timing and its log. If one fails, you retry that stage, not the whole run. And every run has a time and token budget, so you always see what it costs.
>
> *[CUE: Move to the numbers.]*
>
> These numbers are measured, not estimated. One logged run on a live Proofpoint article took forty-five seconds. It produced one hundred and eighteen unique indicators, nine techniques and fifteen hunt queries, with none failing lint. That run used our offline engine, with no AI model at all. Claude agents add the deeper narrative and detection reasoning.

## Slide 5: Three ways in, including one while you sleep

**Visual layout.** Two equal screenshots side by side, New research on the left and the digest on the right. Three-card strip beneath: Paste, Forward, Wake up.

**On the slide**

- Paste a headline, CVE, actor or URL; duplicate check first
- Forward a vendor email; links, CVEs and client routing extracted
- Wake up to a ranked digest with hunt queries included

**Screenshot 5A.** Research → New research, with a real headline and URL filled in. Highlight: (1) Threat seed: headline, CVE, actor or URL; (2) Import email.

**Screenshot 5B.** Open localhost:3000/api/digest/preview (takes about 15 s). Highlight: (1) Why it ranked; (2) One-click Start research.

**Say** (finish by 4:15)

> Research starts three ways. Paste a seed, and ThreatLens first checks whether you already have research on it.
>
> *[CUE: Point to 5A marker 2.]*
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

**Screenshot 6A.** ToolShell → Research path tab, All workspaces. Scroll to the bottom of the page so the graph fills the frame. Highlight: (1) Sources; (2) Attack behaviours; (3) Detections.

**Screenshot 6B.** ToolShell → Sources tab. Highlight: (1) “Sources disagree” panel; (2) Publisher reliability (B2).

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

**Screenshot 7A.** ToolShell → Hunts tab → IoA filter, workspace switcher set to Contoso Energy. Highlight: (1) Mapped for Contoso Energy; (2) Source trail; (3) Copy mapped.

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

**Screenshot 8A.** BlueMoon Exploit Kit → IoCs tab, after adding OSINT keys and enriching. Highlight: (1) Verdict; (2) Reputation; (3) Hidden from hunts.

**Say** (finish by 6:45)

> Indicators are noisy, so ThreatLens cleans them. It normalises, removes duplicates, filters known-good values, and checks reputation through seven OSINT integrations, including VirusTotal and GreyNoise.
>
> *[CUE: Marker 3. If live, tick api.ipify.org and choose Mark false positive.]*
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

**Screenshot 9A.** BlueMoon → Report tab, signed in as a reviewer (R. Iyer). Highlight: (1) Grounding gate result; (2) Export menu.

**Screenshot 9B.** Dashboard, period selector set to Last quarter. Highlight: (1) KPIs; (2) ATT&CK coverage.

**Say** (finish by 7:45)

> Automation without control is a liability, so a person always publishes.
>
> *[CUE: 9A marker 1, the green Grounding checks pass chip.]*
>
> This is the publish gate. If a claim cites no source, or an ATT&CK quote doesn't match its stored article, publishing is blocked until a person takes responsibility for it. Every save is a version, and views, edits and exports are audited.
>
> *[CUE: 9A marker 2, the export menu.]*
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

**Screenshot 10A.** Settings → System, after keys are set and ATT&CK is synced. Crop to the four cards. Highlight: (1) LLM agents; (2) Open-web search; (3) Sync now.

**Say** (finish by 8:35)

> What does it take to run? Less than you would expect. A Python API, a web front end, and headless Chromium for PDFs and script-heavy articles. It starts on one machine, or with Docker and PostgreSQL.
>
> To stay live, it needs outbound HTTPS and API keys. Each key adds capability, and if one is missing, ThreatLens falls back to what it has.
>
> *[CUE: Point to 10A, the status cards.]*
>
> This screen shows what is connected. For production, put it behind your single sign-on proxy.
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

- ROI: 45 s measured, live article to draft with 15 queries
- Usability: one record, nine views, eight exports
- Scalability: research once, hunt for every client
- Engineering proof: 79 automated tests passing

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

## Before you capture screenshots or go live

1. **Set `ANTHROPIC_API_KEY` in `api/.env` and restart the API.** It is empty now, so New research shows a blue "Offline mode" banner, and the BlueMoon summary reads like raw article text. Re-run BlueMoon with the key on before capturing 9A.
2. **Set the dashboard to Last quarter.** All your data is from August and September 2026, so the default "This quarter" shows zeros everywhere.
3. **Add OSINT keys (Settings → OSINT API keys, as S. Kapoor, the lead).** Then enrich the BlueMoon indicators. Without keys, the Reputation column on slide 8 says "Not enriched" on every row.
4. **Use Contoso Energy for the hunt demo, not Acme Bank.** On ToolShell, the automatic applicability check marks Acme as exposed because it runs SharePoint Online, while its hunt result says Not applicable (the flaw is on-premises only). A judge could spot the contradiction.
5. **Always paste a seed URL in a live run.** With no URL and no Brave key, a run can stop at Source discovery with "No sources found". This happened in TR-2026-0143.
6. **Hide the failed run.** TR-2026-0143 shows a red Failed chip on the Research page. Archive it before you show that page.
7. **Click Settings → System → Sync now.** The app is on the bundled 104 techniques until you do.
8. **Capture at 1440 × 900, browser zoom 100%.** The numbered markers on the slides are placed for that size. Use a production build (`npm run build`, then `npm run start` in `web`) so the Next.js "N" badge does not cover the account menu.
9. **Load the digest preview tab before you start.** It takes about 15 seconds. It shows "Not researched automatically" because a preview never runs research.

To insert a screenshot, click the picture icon in the dashed frame and choose the file. It covers the guide text. The markers stay on top; nudge them if needed.

## What you can and cannot claim

| Claim | Status |
|---|---|
| 45 seconds, 118 indicators, 9 techniques, 15 queries, 0 failed lint | **Measured** in run RUN-TR-2026-0145 (29 Sep 2026): one live Proofpoint article, offline engine, CVE lookups included |
| 79 tests passing | **Verified** on 25 Nov 2026 |
| "A morning of manual work" | **Your team's experience**, from the README. It has not been timed. Time one manual run if you can, and quote that |
| 19 publishers | **True for the allow-list.** 18 have an RSS feed (CERT-EU has none). On 25 Nov 2026, 13 returned entries. Sophos and CISA refused the request, Eye Security's address was not found, Trend Micro was blocked by the address check, and Mandiant's feed was empty. Do not say "19 live feeds" or "we pull CISA advisories live" |
| ToolShell record | **Reference data curated from five public reports**, not pipeline output. The page itself says "Dry-run record". Its "7 min 42 s" activity line is sample data, so never quote it |
| Dashboard numbers, including 24 h median time to publish | **Demo data.** Show the screen, not the numbers |
| Ten formats | Sigma plus nine query languages. pySigma backends cover SPL, both KQL types and ES\|QL; a built-in translator or the AI covers the rest |
| Publish gate | Blocks missing or unknown sources, ATT&CK quotes that don't match stored articles, and disputed conflicts. A human edit or approval turns most blocks into warnings. Drafts can still be exported, so say "published", not "sent" |
| Single sign-on | Works through an OIDC proxy. Native OIDC is not built yet |
| Budgets | Warn at 80%. They only stop a run when `BUDGET_ENFORCE` is on |
| Email webhook | `INTAKE_WEBHOOK_SECRET` must be a real environment variable. Outside Docker, setting it only in `api/.env` has no effect |

## Likely judge questions

**What if the AI invents something?** Every item must cite a source in the record, and ATT&CK quotes are checked against the stored article text. Technique IDs are validated against the ATT&CK catalogue. Anything that fails blocks publishing until a person takes responsibility for it.

**What if a malicious article tries to manipulate the AI?** Article text is passed as tagged, untrusted data, and the model is told never to follow instructions in it. The fetcher never logs in or submits forms, and it refuses internal addresses, including on redirects.

**Does client data leave the building?** OSINT and CVE lookups send only public indicators and CVE IDs. Seeds and public article text do go to the AI provider when the key is set, so do not paste client-confidential text as a seed.

**How is this different from a chatbot?** A chatbot gives you text. ThreatLens gives you a versioned record, client-mapped queries, coverage gaps, a review gate and export formats, all traceable to source.

**What does it cost to run?** Each depth has a token budget: 250,000 for quick, 600,000 for standard and 1.2 million for deep. Time budgets are 5, 10 and 20 minutes. They are targets you can turn into hard limits.

**How does it scale?** Today it is a single API process with two parallel runs, which suits one team. The run function is already a standalone task entry point, so moving to a job queue for several servers is the planned next step.

**What broke while you were building it?** Vendor feeds move or block clients. The pipeline logs the failure and carries on with the rest. Feed-health monitoring is a natural next addition.
