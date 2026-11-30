/** Chapter timing shared by the composition and the .srt writer. */
import { CHAPTERS, FPS, LEAD_SECONDS, TAIL_SECONDS, type Chapter } from "../script/chapters";
import timingJson from "../public/vo/timing.json";

export type Caption = { text: string; start: number; end: number };
export type ChapterTiming = { chapter: Chapter; from: number; frames: number; audio: string | null; captions: Caption[] };

const timing = timingJson as { engine: string; chapters: Record<string, { audio: string | null; seconds: number | null; captions: Caption[] }> };

export const ENGINE = timing.engine;

export function timeline(): { chapters: ChapterTiming[]; total: number } {
  let from = 0;
  const chapters = CHAPTERS.map((chapter) => {
    const t = timing.chapters[chapter.id];
    const spoken = t?.seconds ? LEAD_SECONDS + t.seconds + TAIL_SECONDS : 0;
    const frames = Math.round(Math.max(chapter.seconds, spoken) * FPS);
    const out = { chapter, from, frames, audio: t?.audio ?? null, captions: t?.captions ?? [] };
    from += frames;
    return out;
  });
  return { chapters, total: from };
}
