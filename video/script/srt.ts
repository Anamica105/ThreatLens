/** Write out/threatlens-walkthrough.srt from the same timeline the video uses. */
import fs from "node:fs";
import path from "node:path";
import { FPS, LEAD_SECONDS } from "./chapters";
import { timeline } from "../src/timeline";

const ts = (s: number) => {
  const ms = Math.max(0, Math.round(s * 1000));
  const h = Math.floor(ms / 3600000), m = Math.floor((ms % 3600000) / 60000), sec = Math.floor((ms % 60000) / 1000);
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(sec).padStart(2, "0")},${String(ms % 1000).padStart(3, "0")}`;
};

const { chapters, total } = timeline();
let n = 0;
const lines: string[] = [];
for (const c of chapters) {
  const base = c.from / FPS + LEAD_SECONDS;
  for (const cap of c.captions) {
    lines.push(String(++n), `${ts(base + cap.start)} --> ${ts(base + cap.end + 0.25)}`, cap.text, "");
  }
}
const out = path.resolve(__dirname, "..", "out", "threatlens-walkthrough.srt");
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, lines.join("\n"));
console.log(`${n} captions · ${(total / FPS).toFixed(1)} s → ${out}`);
