/**
 * Narration audio, one WAV per chapter, plus public/vo/timing.json (duration and per-caption timings).
 *
 * Engine order:
 *   1. ElevenLabs  if ELEVENLABS_API_KEY is set (ELEVENLABS_VOICE_ID optional)   -> sends only the narration text
 *   2. OpenAI TTS  if OPENAI_API_KEY is set                                     -> sends only the narration text
 *   3. Windows offline voice (System.Speech, Microsoft Zira) on Windows          -> nothing leaves the machine
 *   4. none: captions only (timing.json still written; chapters use their planned dwell)
 *   TTS=none forces captions-only.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { CHAPTERS } from "./chapters";

const OUT = path.resolve(__dirname, "..", "public", "vo");
fs.mkdirSync(OUT, { recursive: true });

/** Caption chunks: one sentence per caption; a sentence over 13 words is split into balanced parts, each break at
 *  the comma / colon / semicolon closest to the ideal point (so no "…block publishing until" fragments). */
export function chunks(text: string): string[] {
  const out: string[] = [];
  for (const s of text.match(/[^.!?]+[.!?]+/g) ?? [text]) {
    const words = s.trim().split(/\s+/);
    if (words.length <= 13) { out.push(s.trim()); continue; }
    const parts = Math.ceil(words.length / 12);
    let start = 0;
    for (let p = 1; p < parts; p++) {
      const ideal = Math.round(start + (words.length - start) / (parts - p + 1));
      let best = ideal, bestCost = Infinity;
      for (let i = start + 3; i <= words.length - 3; i++) {
        const left = i - start, right = Math.ceil((words.length - i) / (parts - p));
        const cost = Math.abs(i - ideal) + (/[,:;]$/.test(words[i - 1]) ? 0 : 5) + (left > 14 || right > 14 ? 50 : 0);
        if (cost < bestCost) { best = i; bestCost = cost; }
      }
      out.push(words.slice(start, best).join(" "));
      start = best;
    }
    out.push(words.slice(start).join(" "));
  }
  return out;
}

function wavSeconds(file: string): number {
  const b = fs.readFileSync(file);
  let i = 12, rate = 0, channels = 0, bits = 0;
  while (i < b.length) {
    const id = b.toString("ascii", i, i + 4), size = b.readUInt32LE(i + 4);
    if (id === "fmt ") { channels = b.readUInt16LE(i + 10); rate = b.readUInt32LE(i + 12); bits = b.readUInt16LE(i + 22); }
    if (id === "data") return size / (rate * channels * (bits / 8));
    i += 8 + size + (size % 2);
  }
  throw new Error("no data chunk in " + file);
}

async function eleven(text: string, file: string) {
  const voice = process.env.ELEVENLABS_VOICE_ID ?? "21m00Tcm4TlvDq8ikWAM";
  const r = await fetch(`https://api.elevenlabs.io/v1/text-to-speech/${voice}?output_format=pcm_22050`, {
    method: "POST", headers: { "xi-api-key": process.env.ELEVENLABS_API_KEY!, "Content-Type": "application/json" },
    body: JSON.stringify({ text, model_id: "eleven_multilingual_v2", voice_settings: { stability: 0.6, similarity_boost: 0.75 } }),
  });
  if (!r.ok) throw new Error(`ElevenLabs ${r.status}`);
  writePcmWav(Buffer.from(await r.arrayBuffer()), 22050, file);
}

async function openai(text: string, file: string) {
  const r = await fetch("https://api.openai.com/v1/audio/speech", {
    method: "POST", headers: { Authorization: `Bearer ${process.env.OPENAI_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({ model: "gpt-4o-mini-tts", voice: "alloy", input: text, response_format: "wav", speed: 0.95 }),
  });
  if (!r.ok) throw new Error(`OpenAI TTS ${r.status}`);
  fs.writeFileSync(file, Buffer.from(await r.arrayBuffer()));
}

function writePcmWav(pcm: Buffer, rate: number, file: string) {
  const h = Buffer.alloc(44);
  h.write("RIFF", 0); h.writeUInt32LE(36 + pcm.length, 4); h.write("WAVE", 8); h.write("fmt ", 12);
  h.writeUInt32LE(16, 16); h.writeUInt16LE(1, 20); h.writeUInt16LE(1, 22); h.writeUInt32LE(rate, 24);
  h.writeUInt32LE(rate * 2, 28); h.writeUInt16LE(2, 32); h.writeUInt16LE(16, 34); h.write("data", 36); h.writeUInt32LE(pcm.length, 40);
  fs.writeFileSync(file, Buffer.concat([h, pcm]));
}

function windows(text: string, file: string) {
  const txt = file.replace(/\.wav$/, ".txt");
  fs.writeFileSync(txt, text, "utf8");
  const ps = `Add-Type -AssemblyName System.Speech; $s = New-Object System.Speech.Synthesis.SpeechSynthesizer;
    $v = $s.GetInstalledVoices() | Where-Object { $_.VoiceInfo.Name -like '*Zira*' } | Select-Object -First 1;
    if ($v) { $s.SelectVoice($v.VoiceInfo.Name) }; $s.Rate = 0; $s.Volume = 100;
    $fmt = New-Object System.Speech.AudioFormat.SpeechAudioFormatInfo(44100, [System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen, [System.Speech.AudioFormat.AudioChannel]::Mono);
    $s.SetOutputToWaveFile('${file.replace(/'/g, "''")}', $fmt); $s.Speak([IO.File]::ReadAllText('${txt.replace(/'/g, "''")}')); $s.Dispose()`;
  execFileSync("powershell", ["-NoProfile", "-Command", ps], { stdio: "inherit" });
  fs.rmSync(txt);
}

async function main() {
  const forced = process.env.TTS;
  const engine = forced === "none" ? "none" : process.env.ELEVENLABS_API_KEY ? "elevenlabs" : process.env.OPENAI_API_KEY ? "openai"
    : process.platform === "win32" ? "windows" : "none";
  console.log("narration engine:", engine);
  const timing: Record<string, { audio: string | null; seconds: number | null; captions: { text: string; start: number; end: number }[] }> = {};
  for (const ch of CHAPTERS) {
    const file = path.join(OUT, `${ch.id}.wav`);
    let seconds: number | null = null;
    try {
      if (engine === "elevenlabs") await eleven(ch.narration, file);
      else if (engine === "openai") await openai(ch.narration, file);
      else if (engine === "windows") windows(ch.narration, file);
      if (engine !== "none") seconds = wavSeconds(file);
    } catch (e) {
      console.warn(`  ${ch.id}: TTS failed (${(e as Error).message}); captions only`);
    }
    // Captions: spread over the spoken duration (or the planned dwell), weighted by word count.
    const parts = chunks(ch.narration);
    const words = parts.map((p) => p.split(/\s+/).length);
    const total = words.reduce((a, n) => a + n, 0);
    const span = seconds ?? ch.seconds - 3.2;
    let t = 0;
    const captions = parts.map((text, i) => {
      const d = (words[i] / total) * span;
      const cap = { text, start: +t.toFixed(2), end: +(t + d).toFixed(2) };
      t += d;
      return cap;
    });
    timing[ch.id] = { audio: seconds ? `vo/${ch.id}.wav` : null, seconds, captions };
    console.log(`  ${ch.id.padEnd(10)} ${seconds ? seconds.toFixed(1) + "s" : "captions only"} · ${parts.length} captions`);
  }
  fs.writeFileSync(path.join(OUT, "timing.json"), JSON.stringify({ engine, chapters: timing }, null, 2));
}

main().catch((e) => { console.error(e); process.exit(1); });
