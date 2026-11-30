/**
 * Fresh Light-theme screenshots for the presentation deck (pitch/deck-2026-11/shots). 2x device scale, so they stay
 * sharp on a projector. Full-viewport shots plus tight crops of each feature.
 *   npx tsx capture/deck-shots.ts
 */
import fs from "node:fs";
import path from "node:path";
import { chromium, type Locator, type Page } from "playwright";

const WEB = process.env.TL_WEB ?? "http://127.0.0.1:3000";
const OUT = path.resolve(__dirname, "..", "..", "pitch", "deck-2026-11", "shots");
const HIDE = `nextjs-portal, [data-nextjs-toast] { display: none !important; } ::-webkit-scrollbar { width: 0 !important; height: 0 !important; }`;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function open(page: Page, url: string, settle = 2500) {
  await page.goto(WEB + url, { waitUntil: "networkidle", timeout: 60000 });
  await page.addStyleTag({ content: HIDE });
  await sleep(settle);
}
async function shot(page: Page, name: string, target?: Locator | { x: number; y: number; width: number; height: number }) {
  const file = path.join(OUT, `${name}.png`);
  if (!target) await page.screenshot({ path: file });
  else if ("x" in target) await page.screenshot({ path: file, clip: target });
  else await target.first().screenshot({ path: file });
  console.log("  ", name);
}

(async () => {
  fs.mkdirSync(OUT, { recursive: true });
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 2, colorScheme: "light",
    permissions: ["clipboard-read", "clipboard-write"] });
  await ctx.addInitScript(() => {
    localStorage.setItem("tl.user", "skapoor"); localStorage.setItem("tl.theme", "light"); localStorage.setItem("tl.ws", "acme");
    localStorage.setItem("tl.digest.hours", "168"); localStorage.setItem("tl.dialect.acme", "s1ql"); localStorage.setItem("tl.variant", "broad");
  });
  const page = await ctx.newPage();

  // Slide 4: Command Center + Digest
  await open(page, "/dashboard?ws=acme", 3500);
  await shot(page, "s4_dashboard");
  await shot(page, "s4_pulse", page.locator('[aria-label="Morning operations pulse"]'));
  await open(page, "/digest?ws=acme");
  await shot(page, "s4_digest");
  await page.getByRole("radio", { name: "Multi-source" }).click();
  await sleep(800);
  await shot(page, "s4_digest_multi", { x: 300, y: 150, width: 1460, height: 560 });

  // Slide 5: Threat Radar + Zero-Day Fast-Track
  const outlook = "AT-2026-0421";
  await open(page, `/radar?ws=acme&item=${outlook}`);
  await shot(page, "s5_radar");
  await page.locator('[aria-label="Client mapping"] button').first().click();
  await sleep(1200);
  await shot(page, "s5_radar_drawer", { x: 1236, y: 56, width: 684, height: 640 });
  await page.keyboard.press("Escape");
  await open(page, "/zeroday?cve=CVE-2026-136716&ws=acme", 2000);
  const card = page.locator('[aria-label="Zero-Day Action Card"]');
  await card.waitFor({ timeout: 60000 });
  await sleep(1200);
  await card.evaluate((el) => el.scrollIntoView({ block: "start" }));
  await page.evaluate(() => window.scrollBy(0, -80));
  await sleep(500);
  await shot(page, "s5_zeroday", { x: 286, y: 70, width: 1490, height: 700 });

  // Slide 6: Hunter's Cockpit (SentinelOne S1QL 2.0, Broad Sweep)
  await open(page, "/research/TR-2026-0142?ws=acme&tab=hunts", 3000);
  const cp = page.locator('[data-cockpit^="research-"]').first();
  await cp.evaluate((el) => el.scrollIntoView({ block: "start" }));
  await page.evaluate(() => window.scrollBy(0, -60));
  await cp.locator('[role="option"]', { hasText: /worker spawns/i }).first().click();
  await cp.getByRole("tab", { name: "SentinelOne", exact: true }).click();
  await sleep(600);
  await shot(page, "s6_cockpit", cp);
  await shot(page, "s6_switcher", cp.locator("section").first());

  // Slide 7: Attack Lab
  await open(page, "/attack-lab?item=clickfix-stealc-asyncrat&ws=acme", 3000);
  await page.locator('svg [role="button"][aria-label^="Stage 2"]').first().click();
  await sleep(600);
  await page.evaluate(() => window.scrollBy(0, 400));
  await sleep(500);
  await shot(page, "s7_attacklab", { x: 826, y: 40, width: 950, height: 1040 });
  await page.locator('svg [role="button"][aria-label^="Stage 1"]').first().click().catch(() => {});
  const sq = page.locator("#stage-queries");
  await sq.evaluate((el) => el.scrollIntoView({ block: "start" }));
  await sleep(600);
  await shot(page, "s7_stage_queries", sq);

  // Slide 8: Trust, review gate, exports
  await open(page, "/research/TR-2026-0142?ws=acme&tab=sources", 3000);
  await shot(page, "s8_source", page.locator("#source-S1"));
  await open(page, "/research/TR-2026-0146?ws=acme", 4000);
  await shot(page, "s8_quarantine", page.locator('[role="status"]:has-text("Single-Source Unverified")'));
  await open(page, "/research/TR-2026-0147?ws=acme", 3000);
  await shot(page, "s8_review_gate", { x: 300, y: 100, width: 1460, height: 420 });
  await open(page, "/research/TR-2026-0142?ws=acme", 3000);
  await page.getByRole("button", { name: "More export formats" }).click();
  await sleep(700);
  await shot(page, "s8_exports", page.locator('[role="menu"]'));

  await browser.close();
})().catch((e) => { console.error(e); process.exit(1); });
