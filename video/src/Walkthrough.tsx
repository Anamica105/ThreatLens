import { AbsoluteFill, Audio, Sequence, interpolate, staticFile, useCurrentFrame, useVideoConfig } from "remotion";
import { LEAD_SECONDS, TITLE_CARD_SECONDS, type Chapter } from "../script/chapters";
import { ClosingGraphic, ProblemGraphic } from "./components/Graphics";
import { Callouts, Captions, ChapterCard, Header } from "./components/Overlays";
import { RecScreen, Screen } from "./components/Screen";
import { C } from "./theme";
import { timeline, type Caption } from "./timeline";
import recJson from "../public/rec/rec.json";

/** Continuous recordings (capture/record.ts); chapters without one fall back to their step stills. */
const REC = recJson as unknown as Record<string, React.ComponentProps<typeof RecScreen>["rec"]>;

function ChapterScene({ chapter, frames, audio, captions, count }: { chapter: Chapter; frames: number; audio: string | null; captions: Caption[]; count: number }) {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  // gentle fade in / out at chapter boundaries
  const o = interpolate(frame, [0, 10, frames - 12, frames], [0, 1, 1, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const graphic = chapter.beats.find((b) => b.kind === "graphic");
  return (
    <AbsoluteFill style={{ opacity: o }}>
      <Header chapter={chapter} total={count} />
      {graphic?.kind === "graphic" && graphic.name === "problem" && <ProblemGraphic />}
      {graphic?.kind === "graphic" && graphic.name === "closing" && <ClosingGraphic />}
      {!graphic && (REC[chapter.id] ? <RecScreen id={chapter.id} rec={REC[chapter.id]} /> : <Screen beats={chapter.beats} chapterFrames={frames} />)}
      <Callouts chapter={chapter} />
      <Captions captions={captions} offset={LEAD_SECONDS} />
      {audio && (
        <Sequence from={Math.round(LEAD_SECONDS * fps)} layout="none">
          <Audio src={staticFile(audio)} />
        </Sequence>
      )}
      <ChapterCard chapter={chapter} seconds={TITLE_CARD_SECONDS} />
    </AbsoluteFill>
  );
}

export function Walkthrough() {
  const { chapters } = timeline();
  return (
    <AbsoluteFill style={{ background: `radial-gradient(1600px 900px at 30% 20%, #0f1a33 0%, ${C.bg} 60%)` }}>
      {chapters.map((t) => (
        <Sequence key={t.chapter.id} from={t.from} durationInFrames={t.frames} name={`${t.chapter.n}. ${t.chapter.title}`}>
          <ChapterScene chapter={t.chapter} frames={t.frames} audio={t.audio} captions={t.captions} count={chapters.length} />
        </Sequence>
      ))}
    </AbsoluteFill>
  );
}
