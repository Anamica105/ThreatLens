import { interpolate, useCurrentFrame, useVideoConfig } from "remotion";
import type { Chapter } from "../../script/chapters";
import type { Caption } from "../timeline";
import { C, INTER, JAKARTA, L } from "../theme";

const clamp = { extrapolateLeft: "clamp", extrapolateRight: "clamp" } as const;

export function Logo({ size = 44 }: { size?: number }) {
  return (
    <div style={{ display: "flex", alignItems: "center", gap: size * 0.32 }}>
      <svg width={size} height={size} viewBox="0 0 48 48" aria-hidden>
        <rect width="48" height="48" rx="12" fill={C.accent} />
        <circle cx="21" cy="21" r="10" fill="none" stroke="white" strokeWidth="4" />
        <path d="M28.5 28.5 L37 37" stroke="white" strokeWidth="4.5" strokeLinecap="round" />
        <circle cx="21" cy="21" r="3.2" fill="white" />
      </svg>
      <span style={{ fontFamily: JAKARTA, fontWeight: 800, fontSize: size * 0.62, color: C.text, letterSpacing: -0.5 }}>ThreatLens</span>
    </div>
  );
}

/** Top bar: logo, chapter title and a 10-step progress track. */
export function Header({ chapter, total }: { chapter: Chapter; total: number }) {
  return (
    <div style={{ position: "absolute", left: 64, right: 64, top: 30, height: 52, display: "flex", alignItems: "center", gap: 28 }}>
      <Logo size={36} />
      <div style={{ width: 1, height: 28, background: C.line }} />
      <div style={{ fontFamily: JAKARTA, fontWeight: 700, fontSize: 24, color: C.text }}>
        <span style={{ color: C.accent, marginRight: 12 }}>{String(chapter.n).padStart(2, "0")}</span>{chapter.title}
      </div>
      <div style={{ marginLeft: "auto", display: "flex", gap: 6 }}>
        {Array.from({ length: total }).map((_, i) => (
          <span key={i} style={{ width: i + 1 === chapter.n ? 34 : 14, height: 6, borderRadius: 3,
            background: i + 1 < chapter.n ? "rgba(124,131,255,0.55)" : i + 1 === chapter.n ? C.accent : C.line }} />
        ))}
      </div>
    </div>
  );
}

function Card({ who, color, soft, headline, body, delay, icon }: {
  who: string; color: string; soft: string; headline: string; body: string; delay: number; icon: React.ReactNode;
}) {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  const o = interpolate(frame, [delay * fps, (delay + 0.6) * fps], [0, 1], clamp);
  return (
    <div style={{ opacity: o, transform: `translateX(${(1 - o) * 24}px)`, background: C.panel, border: `1px solid ${C.line}`,
      borderRadius: 14, overflow: "hidden", boxShadow: "0 16px 40px rgba(0,0,0,0.35)" }}>
      <div style={{ height: 4, background: color }} />
      <div style={{ padding: "20px 22px 22px" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, fontFamily: INTER, fontWeight: 600, fontSize: 15, letterSpacing: 1.6,
          textTransform: "uppercase", color }}>
          <span style={{ display: "grid", placeItems: "center", width: 30, height: 30, borderRadius: 8, background: soft }}>{icon}</span>{who}
        </div>
        <div style={{ marginTop: 14, fontFamily: JAKARTA, fontWeight: 700, fontSize: 27, lineHeight: 1.22, color: C.text }}>{headline}</div>
        <div style={{ marginTop: 10, fontFamily: INTER, fontWeight: 500, fontSize: 20, lineHeight: 1.42, color: C.muted, wordBreak: "break-word" }}>{body}</div>
      </div>
    </div>
  );
}

const Briefcase = <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke={C.lead} strokeWidth="2.2" strokeLinecap="round"><rect x="3" y="7" width="18" height="13" rx="2" /><path d="M9 7V5a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v2" /></svg>;
const Crosshair = <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke={C.accent} strokeWidth="2.2" strokeLinecap="round"><circle cx="12" cy="12" r="8" /><path d="M12 2v4M12 18v4M2 12h4M18 12h4" /></svg>;

/** The two dual-audience cards in the right column. */
export function Callouts({ chapter, top = L.column.y }: { chapter: Chapter; top?: number }) {
  const c = L.column;
  return (
    <div style={{ position: "absolute", left: c.x, top, width: c.w, display: "flex", flexDirection: "column", gap: 22 }}>
      <Card who="For leadership" color={C.lead} soft={C.leadSoft} icon={Briefcase} delay={1.8} {...chapter.leadership} />
      <Card who="For analysts" color={C.accent} soft={C.accentSoft} icon={Crosshair} delay={2.6} {...chapter.analyst} />
    </div>
  );
}

/** Synchronised captions: one chunk at a time, two lines max, gentle fades. */
export function Captions({ captions, offset }: { captions: Caption[]; offset: number }) {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  const t = frame / fps - offset;
  const cur = captions.find((c) => t >= c.start - 0.05 && t < c.end + 0.25);
  if (!cur) return null;
  const o = Math.min(interpolate(t, [cur.start - 0.05, cur.start + 0.2], [0, 1], clamp), interpolate(t, [cur.end, cur.end + 0.25], [1, 0], clamp));
  return (
    <div style={{ position: "absolute", left: 120, right: 120, top: L.captions.y, height: L.captions.h, display: "flex", alignItems: "center", justifyContent: "center" }}>
      <div style={{ opacity: o, maxWidth: 1480, textAlign: "center", fontFamily: INTER, fontWeight: 500, fontSize: 38, lineHeight: 1.36, color: C.text,
        background: "rgba(7,11,22,0.7)", padding: "14px 30px", borderRadius: 14, textShadow: "0 2px 12px rgba(0,0,0,0.6)" }}>
        {cur.text}
      </div>
    </div>
  );
}

/** Chapter title card: shown for the first ~1.6 s, then fades to reveal the chapter. */
export function ChapterCard({ chapter, seconds }: { chapter: Chapter; seconds: number }) {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  const end = seconds * fps;
  const o = interpolate(frame, [0, 8, end - 12, end], [0, 1, 1, 0], clamp);
  if (frame > end) return null;
  const rise = interpolate(frame, [0, 18], [16, 0], clamp);
  return (
    <div style={{ position: "absolute", inset: 0, zIndex: 100, opacity: o, display: "grid", placeItems: "center",
      background: `radial-gradient(1200px 600px at 50% 45%, rgba(124,131,255,0.18), transparent 70%), ${C.bg}` }}>
      <div style={{ textAlign: "center", transform: `translateY(${rise}px)` }}>
        <div style={{ fontFamily: INTER, fontWeight: 600, fontSize: 22, letterSpacing: 5, textTransform: "uppercase", color: C.accent }}>
          Chapter {chapter.n} · {chapter.kicker}
        </div>
        <div style={{ marginTop: 18, fontFamily: JAKARTA, fontWeight: 800, fontSize: 76, letterSpacing: -1.5, color: C.text }}>{chapter.title}</div>
      </div>
    </div>
  );
}
