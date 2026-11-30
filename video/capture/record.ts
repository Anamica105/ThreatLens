/**
 * Continuous screen recordings of the live app, one per chapter, choreographed to the narration.
 *
 * Chrome runs with --force-device-scale-factor=2, so the CDP screencast delivers 3840x2160 frames of a 1920x1080 layout
 * (crisp when Remotion zooms in). Each chapter script waits on the chapter clock (`at(t)`, with `cap(i)` = the moment
 * caption i is spoken) and performs real clicks, hovers, typing and smooth scrolls. It logs zoom regions and click
 * points (CSS px in the 1920x1080 frame) that the composition uses for gentle zooms and click ripples. Frames are encoded
 * to public/rec/<chapter>.mp4 at 30 fps for exactly the chapter's length; metadata goes to public/rec/rec.json.
 *
 *   npx tsx capture/record.ts [chapterId ...]
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { chromium, type Browser, type CDPSession, type Locator, type Page } from "playwright";
import { LEAD_SECONDS } from "../script/chapters";
import { timeline } from "../src/timeline";

const WEB = process.env.TL_WEB ?? "http://127.0.0.1:3000";
const ROOT = path.resolve(__dirname, "..", "public", "rec");
const TMP = path.resolve(__dirname, "..", "out", "_frames");
const CLI = path.resolve(__dirname, "..", "node_modules", "@remotion", "cli", "remotion-cli.js");
const HIDE_DEV = `nextjs-portal, [data-nextjs-toast], #__next-build-watcher { display: none !important; }
  * { scroll-behavior: auto !important; } ::-webkit-scrollbar { width: 0 !important; height: 0 !important; }`;

type Box = { x: number; y: number; w: number; h: number };
/** cuts: moments the page jumped (scroll / navigation); the composition dissolves across them. */
type Rec = { duration: number; zooms: { t: number; box: Box | null; label?: string }[]; clicks: { t: number; x: number; y: number }[]; cuts: number[];
  /** holds: while a navigated page loads, the composition keeps showing the frame at `from` until `to` (then dissolves) */
  holds: { from: number; to: number }[] };
const sleep = (ms: number) => new Promise((r) => setTimeout(r, Math.max(0, ms)));

class Session {
  frames: { file: string; t: number }[] = [];
  pending: Promise<void>[] = [];
  rec: Rec;
  t0 = 0;
  private cdp!: CDPSession;
  constructor(public page: Page, public id: string, duration: number, public captions: { start: number }[]) {
    this.rec = { duration, zooms: [], clicks: [], cuts: [], holds: [] };
  }
  get now() { return (Date.now() - this.t0) / 1000; }
  /** Wait until chapter time t (seconds). */
  async at(t: number) { await sleep((t - this.now) * 1000); }
  /** Chapter time at which caption i starts being spoken. */
  cap(i: number) { return LEAD_SECONDS + (this.captions[i]?.start ?? 0); }

  async start() {
    const dir = path.join(TMP, this.id);
    fs.rmSync(dir, { recursive: true, force: true });
    fs.mkdirSync(dir, { recursive: true });
    this.cdp = await this.page.context().newCDPSession(this.page);
    this.cdp.on("Page.screencastFrame", (e: any) => {
      // ack first so Chrome keeps streaming; write to disk asynchronously
      this.cdp.send("Page.screencastFrameAck", { sessionId: e.sessionId }).catch(() => {});
      const file = path.join(dir, `f${String(this.frames.length).padStart(5, "0")}.jpg`);
      // arrival time: Chrome's frame timestamps change clock base after a navigation
      this.frames.push({ file, t: Date.now() - this.t0 });
      this.pending.push(fs.promises.writeFile(file, Buffer.from(e.data, "base64")));
    });
    this.t0 = Date.now();
    await this.cast();
  }
  private async cast() {
    await this.cdp.send("Page.startScreencast", { format: "jpeg", quality: Number(process.env.Q ?? 88), maxWidth: 1920 * Number(process.env.DSF ?? 2), maxHeight: 1080 * Number(process.env.DSF ?? 2) });
  }
  async stop() { await this.cdp.send("Page.stopScreencast").catch(() => {}); await Promise.all(this.pending); }

  async box(target: Locator | Box | null): Promise<Box | null> {
    if (!target) return null;
    if ("x" in target) return target;
    const b = await target.first().boundingBox();
    return b ? { x: Math.round(b.x), y: Math.round(b.y), w: Math.round(b.width), h: Math.round(b.height) } : null;
  }
  /** Ease the composition's view to a region (null = whole screen) from now. */
  async zoom(target: Locator | Box | null, label?: string, pad?: number) {
    let b = await this.box(target);
    if (b && pad) b = { x: b.x - pad, y: b.y - pad, w: b.w + 2 * pad, h: b.h + 2 * pad };
    this.rec.zooms.push({ t: +this.now.toFixed(2), box: b, label });
  }
  async click(l: Locator) {
    const b = await l.first().boundingBox();
    if (b) this.rec.clicks.push({ t: +this.now.toFixed(2), x: Math.round(b.x + b.width / 2), y: Math.round(b.y + b.height / 2) });
    await l.first().click();
  }
  async hover(l: Locator) { await l.first().hover(); }
  /** Jump the window so y (or an element's top minus `offset`) is at the top, and log a cut. At 2x the screencast runs
   *  ~11 fps, too few for a smooth scroll; the composition dissolves across the jump instead. */
  async scroll(to: number | Locator, _ms = 0, offset = 90) {
    const y = typeof to === "number" ? to : await to.first().evaluate((el, off) => el.getBoundingClientRect().top + window.scrollY - off, offset);
    this.rec.cuts.push(+this.now.toFixed(2));
    await this.page.evaluate(`window.scrollTo(0, ${Math.round(y)})`);
    await sleep(350);
  }
  async goto(url: string) {
    await this.page.goto(WEB + url, { waitUntil: "networkidle", timeout: 60000 });
    await this.page.addStyleTag({ content: HIDE_DEV });
    // Chrome ends the screencast on navigation: restart it so the new page is recorded
    if (this.t0) { await this.cdp.send("Page.stopScreencast").catch(() => {}); await this.cast(); }
  }

  /** Navigate during the recording: hold the current frame until `ready` is visible, then cut (dissolve) to the new page. */
  async navigate(url: string, ready: Locator) {
    const from = +this.now.toFixed(2);
    await this.goto(url);
    await ready.first().waitFor({ timeout: 30000 });
    await sleep(450);
    const to = +this.now.toFixed(2);
    this.rec.holds.push({ from, to });
    this.rec.cuts.push(to);
  }

  /** Encode the frames to a constant-30-fps MP4 lasting exactly the chapter. */
  encode() {
    const fr = this.frames.filter((f) => f.t >= -200).sort((a, b) => a.t - b.t);
    if (!fr.length) throw new Error(`${this.id}: no frames`);
    const end = this.rec.duration * 1000;
    const lines: string[] = [];
    fr.forEach((f, i) => {
      const from = i === 0 ? 0 : f.t, to = i + 1 < fr.length ? fr[i + 1].t : end;
      if (to - from <= 0 && i + 1 < fr.length) return;
      lines.push(`file '${f.file.replace(/\\/g, "/")}'`, `duration ${(Math.max(to - from, 1) / 1000).toFixed(4)}`);
    });
    lines.push(`file '${fr[fr.length - 1].file.replace(/\\/g, "/")}'`);
    const list = path.join(TMP, `${this.id}.txt`);
    fs.writeFileSync(list, lines.join("\n") + "\n");
    const out = path.join(ROOT, `${this.id}.mp4`);
    execFileSync(process.execPath, [CLI, "ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "concat", "-safe", "0", "-i", list,
      "-t", this.rec.duration.toFixed(3), "-r", "30", "-fps_mode", "cfr", "-pix_fmt", "yuv420p", "-c:v", "libx264", "-crf", "17", "-preset", "medium", out]);
    fs.rmSync(path.join(TMP, this.id), { recursive: true, force: true });
    fs.rmSync(list, { force: true });
    let peak = 0;
    for (let i = 0, j = 0; i < fr.length; i++) { while (fr[i].t - fr[j].t > 1000) j++; peak = Math.max(peak, i - j + 1); }
    return { frames: fr.length, mb: fs.statSync(out).size / 1e6, peak };
  }
}

// ---------------------------------------------------------------- chapter scripts

/** warm: pages visited before recording so they load instantly when the script navigates to them (dev-server compile, API). */
type Script = { url: string; warm?: string[]; extra?: Record<string, string>; prepare?: (s: Session) => Promise<void>; run: (s: Session) => Promise<void> };

const SCRIPTS: Record<string, Script> = {
  dashboard: {
    url: "/dashboard?ws=acme",
    run: async (s) => {
      const p = s.page;
      await s.zoom(null);
      const pulse = p.locator('[aria-label="Morning operations pulse"]');
      await s.at(s.cap(1) - 0.4); await s.zoom(pulse, "Morning Operations Pulse", 14);
      const cards = pulse.locator("> a");
      await s.at(s.cap(1) + 1.0); await s.hover(cards.nth(0));
      await s.at(s.cap(1) + 3.2); await s.hover(cards.nth(1));
      await s.at(s.cap(2)); await s.hover(cards.nth(2));
      await s.at(s.cap(2) + 2.0); await s.hover(cards.nth(3));
      await s.at(s.cap(3) - 1.6); await s.zoom(null);
      const heat = p.locator('section:has(> header:has-text("MITRE ATT&CK coverage"))');
      await s.scroll(heat, 1200, 100);
      await s.zoom(heat, "ATT&CK coverage", 10);
      await s.at(s.cap(3) + 1.0); await s.hover(p.locator('a[href*="technique=T1505.003"]'));
      await s.at(s.cap(4) - 0.2); await s.hover(p.locator('a[href*="/research?technique=T1595.002"]'));
      await s.at(s.rec.duration - 0.3);
    },
  },
  digest: {
    url: "/digest?ws=acme", extra: { "tl.digest.hours": "168" },
    run: async (s) => {
      const p = s.page;
      await s.zoom(null);
      await s.at(s.cap(0) + 0.8); await s.zoom({ x: 300, y: 70, w: 1460, h: 560 }, "One ranked list · last 7 days");
      await s.at(s.cap(2) - 0.3); await s.click(p.getByRole("radio", { name: "Multi-source" }));
      await sleep(500);
      await s.at(s.cap(3)); await s.zoom({ x: 300, y: 220, w: 1460, h: 520 }, "Covered by several sources = one card");
      await s.at(s.cap(4) - 0.2); await s.click(p.getByRole("radio", { name: /^All/ }));
      await sleep(400); await s.zoom({ x: 300, y: 220, w: 900, h: 640 }, "CISA KEV threats first");
      await s.at(s.rec.duration - 0.3);
    },
  },
  radar: {
    url: "/radar?ws=acme&item=AT-2026-0421",
    run: async (s) => {
      const p = s.page;
      await s.zoom(null);
      const card = p.locator('article[aria-labelledby$="-title"]').first();
      await s.at(s.cap(0) + 1.6); await s.zoom(card, "Microsoft Outlook NTLM leak");
      await s.at(s.cap(1) - 0.2);
      const clients = p.locator('[aria-label="Client mapping"]');
      await s.scroll(clients, 1000, 160);
      await s.zoom(clients, "Relevance for Acme Bank · Banking", 24);
      await s.hover(clients.locator("button").first());
      await s.at(s.cap(2) + 1.4);
      await p.getByLabel("Client", { exact: true }).selectOption({ label: "Contoso Energy" });
      await sleep(500);
      await s.zoom(clients, "Relevance for Contoso Energy · Energy", 24);
      await s.at(s.cap(3) - 0.4); await s.click(clients.locator("button").first());
      await sleep(900);
      await s.zoom({ x: 1300, y: 60, w: 620, h: 1010 }, "What the client needs to hunt it");
      await s.at(s.rec.duration - 0.3);
    },
  },
  zeroday: {
    url: "/zeroday?ws=acme",
    run: async (s) => {
      const p = s.page;
      const form = p.locator("form").first();
      await s.zoom(form, "⚡ Zero-Day Fast-Track", 24);
      await s.at(1.8); await s.click(p.locator("#zd-cve"));
      await p.locator("#zd-cve").pressSequentially("CVE-2026-136716", { delay: 95 });
      await s.at(s.cap(1) + 0.4); await s.click(p.getByRole("button", { name: "Build action card" }));
      const card = p.locator('[aria-label="Zero-Day Action Card"]');
      await card.waitFor({ timeout: 60000 });
      await sleep(600);
      await s.zoom(null);
      await s.scroll(card, 1100, 70);
      await s.zoom(card.locator("header"), "Zero-Day Action Card", 30);
      await s.at(s.cap(2) - 0.2);
      const versions = card.locator('div:has(> h4:has-text("Affected versions"))');
      await s.scroll(versions, 1000, 300);
      await s.zoom(card.locator('div:has(> h4:has-text("Workarounds"))'), "Affected versions and workarounds", 120);
      await s.at(s.cap(3) - 0.2);
      await s.zoom(card.locator('div:has(> h4:has-text("Client exposure"))'), "Which clients run it", 30);
      await s.at(s.cap(3) + 2.8);
      await s.zoom(card.locator('div:has(> h4:has-text("Compromise check"))'), "Compromise checks", 30);
      await s.at(s.rec.duration - 0.3);
    },
  },
  cockpit: {
    url: "/research/TR-2026-0142?ws=acme&tab=hunts", extra: { "tl.dialect.acme": "spl", "tl.variant": "broad" },
    prepare: async (s) => {
      const cp = s.page.locator('[data-cockpit^="research-"]').first();
      await cp.waitFor();
      await cp.evaluate((el) => el.scrollIntoView({ block: "start" }));
      await s.page.evaluate(() => window.scrollBy(0, -110));
    },
    run: async (s) => {
      const p = s.page;
      const cp = p.locator('[data-cockpit^="research-"]').first();
      await s.zoom(cp, "Hunter's Cockpit", 16);
      await s.at(s.cap(1) - 1.4); await s.click(cp.locator('[role="option"]', { hasText: /worker spawns/i }));
      const sw = cp.locator("section");
      await sleep(400); await s.zoom(sw, "One detection, 12 tools", 12);
      const tabs1 = ["Splunk", "Sentinel", "SentinelOne", "CrowdStrike"], tabs2 = ["QRadar", "Elastic", "XQL", "YARA-L", "Sigma"];
      const span1 = s.cap(2) - s.cap(1), span2 = s.cap(3) - s.cap(2);
      for (const [i, t] of tabs1.entries()) { await s.at(s.cap(1) + 0.3 + (i * span1) / tabs1.length); await s.click(cp.getByRole("tab", { name: t, exact: true })); }
      for (const [i, t] of tabs2.entries()) { await s.at(s.cap(2) + 0.2 + (i * span2) / tabs2.length); await s.click(cp.getByRole("tab", { name: t, exact: true })); }
      await s.at(s.cap(3) - 0.5); await s.click(cp.getByRole("tab", { name: "SentinelOne", exact: true }));
      await s.at(s.cap(3) + 0.6); await s.click(cp.getByRole("radio", { name: "Broad Sweep" }));
      await s.at(s.cap(4) + 0.3); await s.click(cp.getByRole("radio", { name: "Strict" }));
      await s.at(s.cap(5) + 0.2); await s.click(cp.getByRole("button", { name: "Copy" }));
      await s.at(s.rec.duration - 0.3);
    },
  },
  attacklab: {
    url: "/attack-lab?item=clickfix-stealc-asyncrat&ws=acme",
    run: async (s) => {
      const p = s.page;
      await s.zoom(null);
      const cycle = p.locator('svg[role="img"], svg').filter({ has: p.locator('[role="button"][aria-label^="Stage 1"]') }).first();
      await s.at(1.2); await s.scroll(330, 1000);
      await s.zoom(cycle, "Attack cycle", 40);
      const node = (n: number) => p.locator(`svg [role="button"][aria-label^="Stage ${n}"]`);
      await s.at(s.cap(1) - 0.2); await s.click(node(1));
      await s.at(s.cap(1) + 1.6); await s.click(node(2));
      const cards = p.locator('div:has(> section h3:has-text("What happens"))').first();
      await s.at(s.cap(2) - 0.4);
      await s.scroll(p.locator('ol[aria-label="Stages"]'), 1000, 120);
      await s.zoom({ x: 860, y: 100, w: 880, h: 960 }, "Three cards per stage");
      await s.at(s.cap(2) + 1.4); await s.click(p.locator('ol[aria-label="Stages"] button').nth(2));
      await s.at(s.cap(3) - 0.2); await s.click(p.locator('ol[aria-label="Stages"] button').nth(3));
      await s.at(s.cap(3) + 1.0); await s.click(p.locator('ol[aria-label="Stages"] button').nth(4));
      await s.at(s.cap(4) - 0.6);
      await s.zoom(null);
      const q = p.locator("#stage-queries");
      await s.scroll(q, 1100, 70);
      await s.zoom(q, "The hunt query for this stage", 10);
      await s.at(s.cap(4) + 1.2); await s.click(q.getByRole("radio", { name: /^All Stages/ }));
      await s.at(s.cap(5) + 0.2); await s.click(q.locator('[role="option"]').nth(2));
      await s.at(s.rec.duration - 0.3);
      void cards;
    },
  },
  trust: {
    url: "/research/TR-2026-0142?ws=acme&tab=sources", warm: ["/research/TR-2026-0146?ws=acme", "/research/TR-2026-0147?ws=acme"],
    run: async (s) => {
      const p = s.page;
      await s.zoom(null);
      await s.at(s.cap(1) - 0.6); await s.zoom({ x: 300, y: 380, w: 1460, h: 560 }, "Every source rated A1–D4");
      await s.at(s.cap(1) + 1.6);
      const banner = p.locator('[role="status"]:has-text("Single-Source Unverified")').first();
      await s.navigate("/research/TR-2026-0146?ws=acme", banner);
      await s.zoom(banner, "Unverified intel is quarantined", 20);
      await s.at(s.cap(2) + 2.6); await s.click(p.getByRole("tab", { name: /^IoCs/ }));
      await sleep(600); await s.zoom({ x: 300, y: 380, w: 1460, h: 560 }, "Held back from SIEM exports");
      await s.at(s.cap(3) - 1.4);
      await s.navigate("/research/TR-2026-0147?ws=acme", p.getByText("unsupported statements block publishing"));
      await s.zoom({ x: 300, y: 100, w: 1460, h: 440 }, "Reviewer publish gate");
      await s.at(s.cap(4) + 0.4); await s.hover(p.getByRole("button", { name: "Publish" }));
      await s.at(s.rec.duration - 0.3);
    },
  },
  exports: {
    url: "/research/TR-2026-0142?ws=acme", warm: ["/library/actors/scattered-spider?ws=acme"],
    run: async (s) => {
      const p = s.page;
      await s.zoom(null);
      await s.at(s.cap(0) + 1.2); await s.click(p.getByRole("button", { name: "More export formats" }));
      await sleep(500);
      const menu = p.locator('[role="menu"]');
      await s.zoom(menu, "One record, every audience", 60);
      const item = (re: RegExp) => menu.locator('[role="menuitem"]', { hasText: re });
      await s.at(s.cap(1)); await s.hover(item(/CISO/));
      await s.at(s.cap(1) + 2.2); await s.hover(item(/SOC analyst/));
      await s.at(s.cap(2)); await s.hover(item(/IT remediation/));
      await s.at(s.cap(2) + 1.1); await s.hover(item(/STIX/));
      await s.at(s.cap(2) + 1.7);
      await p.keyboard.press("Escape");
      await s.navigate("/library/actors/scattered-spider?ws=acme", p.getByText("Techniques (TTP heatmap)"));
      await s.zoom(null, "Threat actor dossier");
      await s.at(s.cap(3) + 1.6); await s.zoom({ x: 300, y: 180, w: 1110, h: 540 }, "Techniques and campaigns across research");
      await s.at(s.rec.duration - 0.3);
    },
  },
};

async function recordChapter(browser: Browser, id: string, duration: number, captions: { start: number }[]) {
  const script = SCRIPTS[id];
  const ctx = await browser.newContext({ viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 2, colorScheme: "dark",
    permissions: ["clipboard-read", "clipboard-write"] });
  const ls = { "tl.user": "skapoor", "tl.theme": "dark", "tl.ws": "acme", ...(script.extra ?? {}) };
  await ctx.addInitScript((e) => { for (const [k, v] of Object.entries(e)) localStorage.setItem(k, v); }, ls);
  const page = await ctx.newPage();
  const s = new Session(page, id, duration, captions);
  for (const u of script.warm ?? []) { await s.goto(u); await sleep(1500); }
  await s.goto(script.url);
  await sleep(2200);
  await script.prepare?.(s);
  await sleep(400);
  await s.start();
  try {
    await script.run(s);
    await s.at(duration);
  } finally {
    await s.stop();
    await ctx.close();
  }
  const r = s.encode();
  console.log(`  ${id.padEnd(10)} ${duration.toFixed(1)}s · ${r.frames} frames · peak ${r.peak} fps · ${r.mb.toFixed(1)} MB · ${s.rec.zooms.length} zooms · ${s.rec.clicks.length} clicks`);
  return s.rec;
}

async function main() {
  fs.mkdirSync(ROOT, { recursive: true });
  fs.mkdirSync(TMP, { recursive: true });
  const only = process.argv.slice(2);
  const metaFile = path.join(ROOT, "rec.json");
  const meta: Record<string, Rec> = fs.existsSync(metaFile) ? JSON.parse(fs.readFileSync(metaFile, "utf8")) : {};
  const browser = await chromium.launch({ args: [`--force-device-scale-factor=${process.env.DSF ?? 2}`] });
  for (const t of timeline().chapters) {
    const id = t.chapter.id;
    if (!SCRIPTS[id] || (only.length && !only.includes(id))) continue;
    meta[id] = await recordChapter(browser, id, t.frames / 30, t.captions);
    fs.writeFileSync(metaFile, JSON.stringify(meta, null, 2));
  }
  await browser.close();
}

main().catch((e) => { console.error(e); process.exit(1); });
