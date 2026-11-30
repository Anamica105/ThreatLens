/**
 * Capture fresh ThreatLens UI for the walkthrough video.
 *
 *   stills  public/shots/<name>.png   1920x1080 viewport at 2x device scale (crisp when Remotion zooms in)
 *   clips   public/clips/<name>.webm  real UI interactions recorded at 1920x1080 (no synthetic cursor)
 *   facts   public/facts.json         live numbers for the callouts + highlight boxes (CSS px in a 1920x1080 frame)
 *
 * Needs the dev servers running (web :3000, api :8000). AUTH_MODE=dev: the user is picked with localStorage tl.user.
 *   npx tsx capture/capture.ts
 */
import { chromium, type Browser, type Page } from "playwright";
import fs from "node:fs";
import path from "node:path";

const WEB = process.env.TL_WEB ?? "http://127.0.0.1:3000";
const API = process.env.TL_API ?? "http://127.0.0.1:8000";
const USER = "skapoor"; // a lead: sees Publish and Settings
const ROOT = path.resolve(__dirname, "..", "public");
const W = 1920, H = 1080;

type Box = { x: number; y: number; w: number; h: number };
const facts: Record<string, unknown> = { captured_at: new Date().toISOString() };
const boxes: Record<string, Box> = {};
const clips: Record<string, { file: string; startMs: number; durationMs: number; marks: Record<string, number> }> = {};

const api = async <T,>(p: string, init?: RequestInit): Promise<T> => {
  const r = await fetch(API + p, { ...init, headers: { "X-User": USER, "Content-Type": "application/json", ...(init?.headers ?? {}) } });
  if (!r.ok) throw new Error(`${p}: ${r.status}`);
  return r.json() as Promise<T>;
};
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const HIDE_DEV = `nextjs-portal, [data-nextjs-toast], #__next-build-watcher { display: none !important; }
  * { scroll-behavior: auto !important; } ::-webkit-scrollbar { width: 0 !important; height: 0 !important; }`;

async function context(browser: Browser, opts: { scale?: number; ws?: string; extra?: Record<string, string> } = {}) {
  const ctx = await browser.newContext({
    viewport: { width: W, height: H }, deviceScaleFactor: opts.scale ?? 2, colorScheme: "dark", reducedMotion: "no-preference",
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const ls = { "tl.user": USER, "tl.theme": "dark", "tl.ws": opts.ws ?? "acme", ...(opts.extra ?? {}) };
  await ctx.addInitScript((entries) => { for (const [k, v] of Object.entries(entries)) localStorage.setItem(k, v); }, ls);
  return ctx;
}

async function open(page: Page, url: string, settle = 1800) {
  await page.goto(WEB + url, { waitUntil: "networkidle", timeout: 60000 });
  await page.addStyleTag({ content: HIDE_DEV });
  await sleep(settle);
}

async function box(page: Page, key: string, selector: string) {
  const el = page.locator(selector).first();
  await el.waitFor({ state: "visible", timeout: 15000 });
  const b = await el.boundingBox();
  if (b) boxes[key] = { x: Math.round(b.x), y: Math.round(b.y), w: Math.round(b.width), h: Math.round(b.height) };
}

async function still(page: Page, name: string) {
  await page.screenshot({ path: path.join(ROOT, "shots", `${name}.png`) });
  console.log("  still", name);
}

/** A real interaction captured as 2x screenshots, one per step: `shot(key)` saves shots/<name>_<key>.png after the
 *  action that precedes it. (Playwright screencasts record at viewport resolution, too soft to zoom into.) */
async function steps(browser: Browser, name: string, url: string, run: (page: Page, shot: (k: string) => Promise<void>) => Promise<void>,
  opts: { ws?: string; extra?: Record<string, string> } = {}) {
  const ctx = await context(browser, { ws: opts.ws, extra: opts.extra });
  const page = await ctx.newPage();
  await open(page, url, 2200);
  const keys: string[] = [];
  await run(page, async (k) => { await sleep(350); await still(page, `${name}_${k}`); keys.push(k); });
  await ctx.close();
  clips[name] = { file: name, startMs: 0, durationMs: 0, marks: Object.fromEntries(keys.map((k, i) => [k, i])) };
}

async function main() {
  for (const d of ["shots"]) fs.mkdirSync(path.join(ROOT, d), { recursive: true });

  // ---------------------------------------------------------------- live facts (API)
  console.log("facts");
  const ccAcme = await api<any>("/api/dashboard/command-center?ws=acme");
  const digest = await api<any>("/api/digest/clusters?hours=168");
  const radar = await api<any>("/api/radar");
  const outlook = radar.threats.find((t: any) => /outlook/i.test(t.title)) ?? radar.threats[0];
  const map = (ws: string) => outlook.mappings.find((m: any) => m.workspace_id === ws);
  const zd = await api<any>("/api/zeroday", { method: "POST", body: JSON.stringify({ cve: "CVE-2026-136716" }) });
  const dets = await api<any>("/api/research/TR-2026-0142/detections");
  // the detection the cockpit chapter shows on screen (IIS worker → encoded PowerShell), Strict variant
  const s1 = dets.detections.find((d: any) => /worker spawns/i.test(d.title))?.queries?.s1ql?.strict?.body
    ?? dets.detections.map((d: any) => d.queries?.s1ql?.broad?.body).find(Boolean);
  const lab = await api<any>("/api/attack-lab/clickfix-stealc-asyncrat");
  const feeds = await api<any>("/api/sources/feeds");
  Object.assign(facts, {
    pulse: { sector_threats: ccAcme.pulse.sector_threats.count, sector_label: ccAcme.scope.label, kev: ccAcme.pulse.sector_threats.kev,
      rules: ccAcme.pulse.arsenal.compiled_rules, dialects: ccAcme.pulse.arsenal.dialects, iocs: ccAcme.pulse.arsenal.active_iocs,
      queue: ccAcme.pulse.queue.pending_hunts + ccAcme.pulse.queue.in_review + ccAcme.pulse.queue.suspicious,
      gaps: ccAcme.heatmap.reduce((n: number, t: any) => n + t.techniques.filter((x: any) => !x.queries).length, 0),
      techniques: ccAcme.heatmap.reduce((n: number, t: any) => n + t.techniques.length, 0) },
    digest: { articles: digest.clusters.reduce((n: number, c: any) => n + c.source_count, 0), threats: digest.clusters.length,
      kev: digest.clusters.filter((c: any) => c.kev).length, multi: digest.clusters.filter((c: any) => c.source_count > 1).length,
      window_hours: digest.window_hours },
    radar: { title: outlook.title, cve: outlook.cves[0], acme: { score: map("acme")?.sector.score, label: map("acme")?.sector.sector_label, exposure: map("acme")?.exposure.status },
      contoso: { score: map("contoso")?.sector.score, label: map("contoso")?.sector.sector_label, exposure: map("contoso")?.exposure.status } },
    zeroday: { cve: zd.cve, title: zd.title, priority: zd.priority.level, kev: !!zd.kev?.listed, epss: zd.epss?.epss ?? null,
      detections: zd.detections.length, archetype: zd.archetype.label, versions: zd.affected_versions.length },
    s1ql: (s1 ?? "").replace(/\s+/g, " ").slice(0, 150),
    lab: { title: lab.title, stage1: lab.stages[0].detections[0]?.title, stages: lab.stages.map((s: any) => s.label) },
    feeds: { tier1: feeds.feeds.filter((f: any) => f.tier === "tier1_verified" && f.enabled).length },
  });

  const browser = await chromium.launch();

  // ---------------------------------------------------------------- stills
  console.log("stills");
  {
    const ctx = await context(browser, { extra: { "tl.digest.hours": "168", "tl.dialect.acme": "spl", "tl.variant": "broad" } });
    const page = await ctx.newPage();

    await open(page, "/dashboard?ws=acme", 3000);
    await box(page, "dash_pulse", '[aria-label="Morning operations pulse"]');
    await box(page, "dash_threats", 'section:has(> header:has-text("Top active threats"))');
    await still(page, "dashboard_top");
    await page.locator('section:has(> header:has-text("MITRE ATT&CK coverage"))').first().scrollIntoViewIfNeeded();
    await page.evaluate(() => window.scrollBy(0, -90));
    await sleep(600);
    const cell = page.locator('a[href*="/library/queries?technique=T1505.003"]').first();
    if (await cell.count()) { await cell.hover(); await sleep(900); }
    await box(page, "dash_heatmap", 'section:has(> header:has-text("MITRE ATT&CK coverage"))');
    await still(page, "dashboard_heatmap");

    await open(page, "/digest?ws=acme", 3000);
    await box(page, "digest_count", 'text=/articles → \\d+ threats/');
    const multi = page.locator('text=/Covered by [2-9]\\d* sources/').first();
    if (await multi.count()) { await multi.scrollIntoViewIfNeeded(); await page.evaluate(() => window.scrollBy(0, -260)); await sleep(500); }
    await still(page, "digest");
    if (await multi.count()) await box(page, "digest_multi", 'text=/Covered by [2-9]\\d* sources/');
    await page.evaluate(() => window.scrollTo(0, 0)); await sleep(400);
    await still(page, "digest_top");

    await open(page, `/radar?ws=acme&item=${outlook.id}`, 3000);
    await box(page, "radar_clients", '[aria-label="Client mapping"]');
    await still(page, "radar_acme");
    await page.locator('[aria-label="Client mapping"] button').first().click();
    await sleep(1500);
    await box(page, "radar_drawer", '[role="dialog"]');
    await still(page, "radar_drawer");

    await open(page, `/radar?ws=contoso&item=${outlook.id}`, 3000);
    await still(page, "radar_contoso");

    await open(page, "/research/TR-2026-0142?ws=acme&tab=sources", 3000);
    await box(page, "sources_s1", "#source-S1");
    await still(page, "sources");
    await open(page, "/research/TR-2026-0146?ws=acme", 3000);
    await page.locator('[role="status"]:has-text("Single-Source Unverified")').first().scrollIntoViewIfNeeded();
    await page.evaluate(() => window.scrollBy(0, -320)); await sleep(500);
    await box(page, "quarantine_banner", '[role="status"]:has-text("Single-Source Unverified")');
    await still(page, "quarantine");
    await open(page, "/research/TR-2026-0147?ws=acme", 3000);
    const pub = page.getByRole("button", { name: /^Publish$|Approve/ }).first();
    if (await pub.count()) await box(page, "publish_button", 'button:has-text("Publish")');
    await still(page, "review_gate");

    await open(page, "/research/TR-2026-0142?ws=acme", 3000);
    await page.getByRole("button", { name: "More export formats" }).click();
    await sleep(800);
    await box(page, "export_menu", '[role="menu"]');
    await still(page, "exports");
    await page.keyboard.press("Escape");

    await open(page, "/actors/Scattered%20Spider?ws=acme", 4000);
    await still(page, "dossier");

    await open(page, "/attack-lab?item=clickfix-stealc-asyncrat&ws=acme", 3000);
    await still(page, "attacklab_top");
    await ctx.close();
  }

  // ---------------------------------------------------------------- interactions (real clicks, captured step by step)
  console.log("interactions");
  await steps(browser, "zd", "/zeroday?ws=acme", async (page, shot) => {
    await shot("0_form");
    const input = page.locator("#zd-cve");
    await input.click();
    await input.pressSequentially("CVE-2026-1", { delay: 60 });
    await shot("1_typing");
    await input.pressSequentially("36716", { delay: 60 });
    await shot("2_typed");
    await page.getByRole("button", { name: "Build action card" }).click();
    await sleep(250);
    await shot("3_building");
    const card = page.locator('[aria-label="Zero-Day Action Card"]');
    await card.waitFor({ timeout: 60000 });
    await sleep(900);
    await card.evaluate((el) => el.scrollIntoView({ block: "start" }));
    await page.evaluate(() => window.scrollBy(0, -80));
    await shot("4_card");
    // the first detection is web-log based (no EDR query); show a process-creation detection in SentinelOne
    const s2 = card.locator('[role="option"]', { hasText: /process spawns a shell/i }).first();
    if (await s2.count()) await s2.click();
    await card.getByRole("tab", { name: "SentinelOne", exact: true }).click();
    await shot("5_s1");
  });

  await steps(browser, "cp", "/research/TR-2026-0142?ws=acme&tab=hunts", async (page, shot) => {
    const cp = page.locator('[data-cockpit^="research-"]').first();
    await cp.evaluate((el) => el.scrollIntoView({ block: "start" }));
    await page.evaluate(() => window.scrollBy(0, -110));
    await sleep(600);
    const opt = cp.locator('[role="option"]', { hasText: /worker spawns|PowerShell/i }).first();
    if (await opt.count()) await opt.click();
    await shot("00_overview");
    const tabs: [string, string][] = [["Splunk", "01"], ["Sentinel", "02"], ["SentinelOne", "03"], ["CrowdStrike", "04"], ["QRadar", "05"],
      ["Elastic", "06"], ["XQL", "08"], ["YARA-L", "09"], ["Sigma", "10"]];
    for (const [t, k] of tabs) {
      await cp.getByRole("tab", { name: t, exact: true }).click();
      await shot(`${k}_${t}`);
      if (t === "Elastic") { await cp.getByRole("radio", { name: "ES|QL" }).click(); await shot("07_ESQL"); }
    }
    await cp.getByRole("tab", { name: "SentinelOne", exact: true }).click();
    await cp.getByRole("radio", { name: "Strict" }).click();
    await shot("11_strict");
    await cp.getByRole("radio", { name: "Broad Sweep" }).click();
    await shot("12_broad");
    await cp.getByRole("button", { name: "Copy" }).first().click();
    await shot("13_copied");
  }, { extra: { "tl.dialect.acme": "spl", "tl.variant": "broad" } });

  await steps(browser, "al", "/attack-lab?item=clickfix-stealc-asyncrat&ws=acme", async (page, shot) => {
    await shot("0_overview");
    for (let n = 1; n <= 5; n++) {
      await page.locator(`svg [role="button"][aria-label^="Stage ${n}"]`).first().click();
      await sleep(500);
      await shot(`${n}_stage`);
    }
    await page.locator(`svg [role="button"][aria-label^="Stage 1"]`).first().click();
    await sleep(400);
    await page.locator("#stage-queries").evaluate((el) => el.scrollIntoView({ block: "start" }));
    await page.evaluate(() => window.scrollBy(0, -70));
    await box(page, "al_queries", "#stage-queries");
    await shot("6_queries");
  });

  fs.rmSync(path.join(ROOT, "clips"), { recursive: true, force: true });
  await browser.close();
  fs.writeFileSync(path.join(ROOT, "facts.json"), JSON.stringify({ ...facts, boxes, clips }, null, 2));
  console.log("facts.json written");
}

main().catch((e) => { console.error(e); process.exit(1); });
