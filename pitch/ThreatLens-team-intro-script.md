# ThreatLens internal team introduction: 10-minute script

About four and a half minutes of talking (481 words at 120 a minute), a four-minute live demo, and over a minute spare. Text in [brackets] is for you, not the audience.

| Slide | Title | Time | Finish by |
|---|---|---|---|
| 1 | ThreatLens | 0:30 | 0:30 |
| 2 | What changes in your day | 0:55 | 1:25 |
| 3 | Your daily workflow in five steps | 0:55 | 2:20 |
| 4 | Live demo: from headline to hunt | 4:00 | 6:20 |
| 5 | Find your way around | 0:45 | 7:05 |
| 6 | Who can do what | 1:00 | 8:05 |
| 7 | Check before you trust it | 1:00 | 9:05 |
| 8 | Start this week | 0:55 | 10:00 |

Slides 9 to 12 are fallback screenshots if the demo fails.

## Before the meeting

1. Start the app and wait until http://localhost:3000 opens. The first start can take a minute.
2. Open these tabs in order, and wait for each to load:
   - Digest: http://localhost:3000/api/digest/preview (7 to 15 seconds)
   - New research: http://localhost:3000/research/new?ws=contoso
   - Hunts: http://localhost:3000/research/TR-2026-0142?tab=hunts&ws=contoso, then click **IoA**
   - Indicators: http://localhost:3000/research/TR-2026-0145?tab=iocs&ws=all
   - In a second browser profile, switch to **R. Iyer** in the account menu, then open http://localhost:3000/research/TR-2026-0145?tab=report&ws=all
3. Copy the Proofpoint URL to your clipboard:

```text
https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit
```

4. Archive TR-2026-0143 if you plan to show the Research page. It has a red Failed chip.
5. Check the room's network reaches the internet. The run needs it.

The demo creates one new draft and marks one indicator. Archive the draft afterwards. To undo the mark, select the indicator under **Hidden from hunts** and choose **Restore**.

## Getting the team onto it

- **Today it is a local app.** It listens on this computer only. Each person can run it locally with `run.ps1`, but each copy has its own separate database.
- **A shared install is a setup task.** It needs a server, `AUTH_MODE=header` behind a single sign-on proxy, and each person added to the user table, because there is no add-user screen.
- **Never expose it on the network in its default mode.** In `dev` mode, anyone who can reach it can act as any user, including a lead.
- **The digest has no menu item yet.** Share the preview link, or turn on the daily email in `api/.env`.
- Agree who the reviewers and leads are before the pilot starts.

## Slide 1: ThreatLens (0:30, finish by 0:30)

[STAGE: Open the five demo tabs before you start.]

Thanks for joining. We built ThreatLens to take the repetitive part out of threat research. The next ten minutes are practical: what changes for you, a live demo, what to watch out for, and how to start this week.


## Slide 2: What changes in your day (0:55, finish by 1:25)

Here is the difference. Today, a new threat means many tabs, five to fifteen articles, and the same hunt rewritten for every client.

[CUE: Sweep down the right-hand column.]

With ThreatLens you start from one record, where every item carries its source. The query is already written for the client you pick. And the report exports from that same record.

Your judgement does not go away. You spend your time checking and hunting, not copying and pasting.


## Slide 3: Your daily workflow in five steps (0:55, finish by 2:20)

Five steps. Check what is new. Start the research, and always paste the article URL, because that gives it something solid to read.

[CUE: Point to card 3.]

Review the draft. This is the step you cannot skip. Then hunt: pick the client, copy the mapped query, and run it in their tool. ThreatLens does not run it for you yet.

Finally, log the result and submit it, so the next person does not start from zero.


## Slide 4: Live demo: from headline to hunt (4:00, finish by 6:20)

[STAGE: Switch to the browser. Tabs already open: 1 digest preview, 2 New research, 3 ToolShell Hunts with Contoso Energy selected, 4 BlueMoon IoCs, 5 a second browser profile signed in as R. Iyer on BlueMoon Report.]

1. DIGEST, 30 seconds. Tab 1.

Say: "This is this morning's vendor news, already grouped and ranked. Each item says why it ranked."

[Do: point to the ranking line, then Start research.]

2. START A RUN, 70 seconds. Tab 2. Workspace Contoso Energy.

[Do: type BlueMoon Exploit Kit, paste the Proofpoint URL, press Enter.]

Say: "It warns me we already have this one, so nobody repeats work. I'll start it anyway so you can see a run."

[Do: click Start research. Point at the stages and the live log while it runs. It takes 25 to 45 seconds.]

3. HUNT, 60 seconds. Tab 3.

Say: "Here is ToolShell, for Contoso. Look at the query: index equals contoso I-I-S. It is already mapped to this client."

[Do: click Copy mapped. Point to the source chips, then Requires.]

4. CLEAN THE INDICATORS, 40 seconds. Tab 4.

Say: "This one is a normal lookup service, not an attacker. I mark it false positive, and the hunts rebuild without it."

[Do: tick api.ipify.org, Mark false positive, confirm.]

5. REVIEW, 40 seconds. Tab 5.

Say: "A hunter cannot publish. A reviewer sees this gate, and an unsourced claim blocks it."

[Do: point to Grounding checks pass, the export menu and Publish. Do not click Publish: this draft came from offline mode.]

[IF ANYTHING FAILS: say "let me show you on the slides" and go to slide 9.]


## Slide 5: Find your way around (0:45, finish by 7:05)

You will live in three tabs. Report to read, Hunts to work, and IoCs to clean up.

[CUE: Point to the shortcuts.]

Two shortcuts are worth learning today. Control K finds anything, including switching client. And the letter N starts new research. Press the question mark to see the rest.

Always check the client name at the top left. It decides which mapping you get.


## Slide 6: Who can do what (1:00, finish by 8:05)

Roles are simple. Everyone can research, hunt and export. Reviewers can also edit report sections during review, and publish. Leads look after clients and keys.

[CUE: Point to the note under the table.]

One honest point. There is no screen to add users yet, so for the pilot we use the built-in demo accounts and switch role from the account menu. And every user can see every client, so please use test data until that is fixed.


## Slide 7: Check before you trust it (1:00, finish by 9:05)

This slide matters most. ThreatLens saves time, but you are still the analyst.

[CUE: Left column.]

Open the source before anything goes to a client. Test each query in a safe search first, because it checks syntax, not whether it catches the attack.

[CUE: Right column.]

Never paste confidential client text as a seed. Once the AI key is on, that text goes to the AI provider. And do not treat a draft as approved, because drafts can be exported.

Right now the AI and reputation keys are off, so summaries are rough. That will improve once the keys are added.


## Slide 8: Start this week (0:55, finish by 10:00)

So here is what I'd like from each of you. Pick one threat you have already researched by hand, and write down how long it took. Run the same one here, review it, and hunt it on a test client.

Then tell me three things: your time, what was wrong, and what was missing.

[CUE: Pause on the closing line.]

That gives us real numbers instead of guesses, and it decides what we build next. Who would like to go first?


## Questions the team may ask

**Will it replace my job?** It drafts and translates. It does not run hunts, judge relevance or publish. A person does each of those.

**Can I trust the output?** Treat it as a draft. Items carry sources, and ATT&CK quotes are checked against the stored article text. Queries are checked for syntax only.

**Does client data leave the building?** Indicator and CVE lookups send only public values. Seed text goes to the AI provider once the AI key is on, so keep confidential text out of seeds.

**Why are the summaries rough?** The AI key is not set, so it runs on rules. Run mode on each record shows Offline heuristics.

**Why did my run find no sources?** Paste the article URL. Without one, and without a web-search key, it can only use vendor feeds.

**A run failed. Do I start again?** No. Use Retry stage. It continues from the failed stage.

**Can I delete research?** Archive it. Archived research can be restored.