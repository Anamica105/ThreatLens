import { AbsoluteFill, Easing, Freeze, Img, OffthreadVideo, interpolate, staticFile, useCurrentFrame, useVideoConfig } from "remotion";
import type { Beat, Box } from "../../script/chapters";
import { C, JAKARTA, L } from "../theme";

const SRC_W = 1920, SRC_H = 1080;
type View = { s: number; x: number; y: number };   // scale (relative to fit) + content-space center
const FULL: View = { s: 1, x: SRC_W / 2, y: SRC_H / 2 };

/** Scale/center that frames `b` (content px) inside the screen with some breathing room. */
function viewFor(b?: Box): View {
  if (!b) return FULL;
  const pad = 1.18;
  const s = Math.max(1, Math.min(SRC_W / (b.w * pad), SRC_H / (b.h * pad), 2.4));   // never zoom out past the full frame
  const half = { w: SRC_W / s / 2, h: SRC_H / s / 2 };
  const cx = Math.min(Math.max(b.x + b.w / 2, half.w), SRC_W - half.w);
  const cy = Math.min(Math.max(b.y + b.h / 2, half.h), SRC_H - half.h);
  return { s, x: cx, y: cy };
}

const ease = Easing.bezier(0.4, 0, 0.2, 1);

function StillBeat({ beat, prev, local }: { beat: Extract<Beat, { kind: "still" }>; prev?: Beat; local: number }) {
  const { fps } = useVideoConfig();
  const to = viewFor(beat.zoom);
  // start from wherever the previous still was framed, so step-by-step captures dissolve in place
  const from = prev && prev.kind === "still" ? viewFor(prev.zoom) : FULL;
  const held = prev?.kind === "still" && prev.zoom === beat.zoom;
  const p = interpolate(local, [0.3 * fps, 1.7 * fps], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp", easing: ease });
  // a very slow drift after the move keeps a still from feeling frozen
  const drift = held ? 0 : interpolate(local, [1.7 * fps, 12 * fps], [0, 0.025], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  const v = { s: from.s + (to.s - from.s) * p + drift, x: from.x + (to.x - from.x) * p, y: from.y + (to.y - from.y) * p };
  const k = L.screen.w / SRC_W;
  const hl = beat.highlight;
  const hlo = hl ? interpolate(local, [1.5 * fps, 2.2 * fps], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" }) : 0;
  return (
    <div style={{ position: "absolute", left: 0, top: 0, width: SRC_W, height: SRC_H, transformOrigin: "0 0",
      transform: `scale(${k}) translate(${SRC_W / 2}px, ${SRC_H / 2}px) scale(${v.s}) translate(${-v.x}px, ${-v.y}px)` }}>
      <Img src={staticFile(beat.src)} style={{ width: SRC_W, height: SRC_H, display: "block" }} />
      {hl && (
        <div style={{ position: "absolute", left: hl.x - 6, top: hl.y - 6, width: hl.w + 12, height: hl.h + 12, borderRadius: 12,
          border: `3px solid ${C.warning}`, boxShadow: `0 0 0 9999px rgba(3,6,14,${0.42 * hlo}), 0 0 28px rgba(251,191,36,${0.55 * hlo})`,
          opacity: hlo }} />
      )}
    </div>
  );
}

/** The app screen: a framed 16:9 window that plays the chapter's beats (stills with zoom + highlight, or real clips). */
export function Screen({ beats, chapterFrames, children }: { beats: Beat[]; chapterFrames: number; children?: React.ReactNode }) {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  const t = frame / fps;
  const idx = Math.max(0, beats.findLastIndex((b) => b.at <= t));
  const s = L.screen;
  const fadeIn = interpolate(frame, [0.6 * fps, 1.3 * fps], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  return (
    <div style={{ position: "absolute", left: s.x, top: s.y, width: s.w, height: s.h, borderRadius: 14, overflow: "hidden",
      background: C.bg2, border: `1px solid ${C.line}`, boxShadow: "0 30px 80px rgba(0,0,0,0.55)", opacity: fadeIn,
      transform: `translateY(${(1 - fadeIn) * 14}px)` }}>
      {beats.map((b, i) => {
        if (b.kind !== "still") return null;
        const start = Math.round(b.at * fps);
        const end = i + 1 < beats.length ? Math.round(beats[i + 1].at * fps) : chapterFrames;
        if (frame < start - 15 || frame > end + 15) return null;
        const local = frame - start;
        // 0.5 s cross-dissolve between beats that change the picture
        const sameAsPrev = i > 0 && beats[i - 1].kind === "still" && b.kind === "still" && (beats[i - 1] as any).src === b.src;
        // steps captured at the same zoom swap quickly (0.25 s) so overlapping text never ghosts; other changes dissolve over 0.5 s
        const held = i > 0 && beats[i - 1].kind === "still" && b.kind === "still" && (beats[i - 1] as any).zoom === b.zoom;
        const half = held ? 4 : 8;
        const opacity = i === 0 || sameAsPrev ? (frame < start ? 0 : 1) : interpolate(frame, [start - half, start + half - 1], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
        const visible = frame >= start - (sameAsPrev ? 0 : 8) && (i + 1 >= beats.length || frame < end + 8);
        if (!visible) return null;
        return (
          <AbsoluteFill key={i} style={{ opacity, zIndex: i }}>
            <StillBeat beat={b} prev={beats[i - 1]} local={local} />
          </AbsoluteFill>
        );
      })}
      {beats[idx] && beats[idx].kind !== "graphic" && (beats[idx] as any).label && (
        <BeatLabel key={idx} text={(beats[idx] as any).label} at={Math.round(beats[idx].at * fps)} />
      )}
      {children}
    </div>
  );
}

function BeatLabel({ text, at }: { text: string; at: number }) {
  const frame = useCurrentFrame();
  const o = interpolate(frame - at, [12, 28], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  return (
    <div style={{ position: "absolute", left: 22, top: 20, zIndex: 50, opacity: o, transform: `translateY(${(1 - o) * -6}px)`,
      padding: "8px 14px", borderRadius: 999, background: "rgba(7,11,22,0.82)", border: `1px solid ${C.line}`,
      color: C.text, fontFamily: JAKARTA, fontWeight: 700, fontSize: 20, letterSpacing: 0.2, backdropFilter: "blur(6px)" }}>
      {text}
    </div>
  );
}

// ---------------------------------------------------------------- continuous recordings (capture/record.ts)

type Rec = { duration: number; zooms: { t: number; box: Box | null; label?: string }[]; clicks: { t: number; x: number; y: number }[]; cuts: number[];
  holds?: { from: number; to: number }[] };

/** A chapter's continuous screen recording, with eased zooms, dissolves across jumps, click ripples and labels. */
export function RecScreen({ id, rec }: { id: string; rec: Rec }) {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  const t = frame / fps;
  // camera: ease 1.3 s from the previous region to each keyframe's region (zoom capped at 2x: the source is 2x)
  const views = rec.zooms.map((z) => ({ t: z.t, v: capView(viewFor(z.box ?? undefined), 2) }));
  let v = views[0]?.v ?? FULL;
  for (let i = 1; i < views.length; i++) {
    if (t < views[i].t) break;
    const p = interpolate(t, [views[i].t, views[i].t + 1.3], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp", easing: ease });
    const a = views[i - 1].v, b = views[i].v;
    v = { s: a.s + (b.s - a.s) * p, x: a.x + (b.x - a.x) * p, y: a.y + (b.y - a.y) * p };
  }
  const k = L.screen.w / SRC_W;
  const src = staticFile(`rec/${id}.mp4`);
  const cut = rec.cuts.map((c) => Math.round(c * fps)).find((cf) => frame >= cf && frame < cf + 11);
  // while a navigated page loads, keep the last frame of the previous page; the cut then dissolves from that frame
  const hold = (rec.holds ?? []).find((h) => t >= h.from && t < h.to);
  const cutFrom = cut !== undefined ? (rec.holds ?? []).find((h) => Math.round(h.to * fps) === cut) : undefined;
  const label = [...rec.zooms].reverse().find((z) => z.t <= t && z.label);
  const s = L.screen;
  const fadeIn = interpolate(frame, [0.6 * fps, 1.3 * fps], [0, 1], { extrapolateLeft: "clamp", extrapolateRight: "clamp" });
  return (
    <div style={{ position: "absolute", left: s.x, top: s.y, width: s.w, height: s.h, borderRadius: 14, overflow: "hidden",
      background: C.bg2, border: `1px solid ${C.line}`, boxShadow: "0 30px 80px rgba(0,0,0,0.55)", opacity: fadeIn,
      transform: `translateY(${(1 - fadeIn) * 14}px)` }}>
      <div style={{ position: "absolute", left: 0, top: 0, width: SRC_W, height: SRC_H, transformOrigin: "0 0",
        transform: `scale(${k}) translate(${SRC_W / 2}px, ${SRC_H / 2}px) scale(${v.s}) translate(${-v.x}px, ${-v.y}px)` }}>
        {hold ? <Freeze frame={Math.round(hold.from * fps)}><OffthreadVideo src={src} muted style={{ position: "absolute", inset: 0, width: SRC_W, height: SRC_H }} /></Freeze>
          : <OffthreadVideo src={src} muted style={{ position: "absolute", inset: 0, width: SRC_W, height: SRC_H }} />}
        {cut !== undefined && (
          <div style={{ position: "absolute", inset: 0, opacity: interpolate(frame, [cut, cut + 10], [1, 0], { extrapolateLeft: "clamp", extrapolateRight: "clamp" }) }}>
            <Freeze frame={cutFrom ? Math.round(cutFrom.from * fps) : Math.max(0, cut - 1)}><OffthreadVideo src={src} muted style={{ width: SRC_W, height: SRC_H }} /></Freeze>
          </div>
        )}
        {rec.clicks.map((c, i) => {
          const d = t - c.t;
          if (d < 0 || d > 0.8) return null;
          const p = d / 0.8;
          return <div key={i} style={{ position: "absolute", left: c.x - 26, top: c.y - 26, width: 52, height: 52, borderRadius: 999,
            border: `3px solid ${C.warning}`, opacity: 0.85 * (1 - p), transform: `scale(${0.5 + p * 0.9})`,
            boxShadow: `0 0 18px rgba(251,191,36,${0.5 * (1 - p)})` }} />;
        })}
      </div>
      {label && <BeatLabel key={label.t} text={label.label!} at={Math.round(label.t * fps)} />}
    </div>
  );
}

function capView(v: View, max: number): View {
  if (v.s <= max) return v;
  const half = { w: SRC_W / max / 2, h: SRC_H / max / 2 };
  return { s: max, x: Math.min(Math.max(v.x, half.w), SRC_W - half.w), y: Math.min(Math.max(v.y, half.h), SRC_H - half.h) };
}
