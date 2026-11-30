import { Easing, Img, interpolate, staticFile, useCurrentFrame, useVideoConfig } from "remotion";
import facts from "../../public/facts.json";
import { C, INTER, JAKARTA, L } from "../theme";
import { Logo } from "./Overlays";

const clamp = { extrapolateLeft: "clamp", extrapolateRight: "clamp" } as const;
const ease = Easing.bezier(0.4, 0, 0.2, 1);

const PAINS = [
  { big: "20+", line: "security blogs to read every morning", color: C.danger },
  { big: "×N", line: "hunt queries rewritten for every client tool", color: C.warning },
  { big: "0", line: "access to most clients' own logs", color: C.muted },
];

/** Chapter 1: three pain points collapse into the ThreatLens logo, then the real workspace appears. */
export function ProblemGraphic() {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  const t = frame / fps;
  const collapse = interpolate(t, [9.5, 11.5], [0, 1], { ...clamp, easing: ease });
  const logo = interpolate(t, [10.8, 12], [0, 1], clamp);
  const shot = interpolate(t, [14, 15.5], [0, 1], { ...clamp, easing: ease });
  const s = L.screen;
  return (
    <div style={{ position: "absolute", left: s.x, top: s.y, width: s.w, height: s.h }}>
      {PAINS.map((p, i) => {
        const appear = interpolate(t, [1.8 + i * 0.9, 2.5 + i * 0.9], [0, 1], clamp);
        const x = (i - 1) * 430 * (1 - collapse);
        return (
          <div key={i} style={{ position: "absolute", left: s.w / 2 - 195 + x, top: 150, width: 390, height: 360, borderRadius: 18,
            background: C.panel, border: `1px solid ${C.line}`, opacity: appear * (1 - collapse), transform: `scale(${1 - collapse * 0.6}) translateY(${(1 - appear) * 20}px)`,
            display: "flex", flexDirection: "column", justifyContent: "center", padding: 36, boxShadow: "0 20px 50px rgba(0,0,0,0.4)" }}>
            <div style={{ height: 4, width: 64, borderRadius: 2, background: p.color }} />
            <div style={{ marginTop: 26, fontFamily: JAKARTA, fontWeight: 800, fontSize: 96, color: p.color, letterSpacing: -2 }}>{p.big}</div>
            <div style={{ marginTop: 12, fontFamily: INTER, fontWeight: 500, fontSize: 28, lineHeight: 1.3, color: C.text }}>{p.line}</div>
          </div>
        );
      })}
      <div style={{ position: "absolute", inset: 0, display: "grid", placeItems: "center", opacity: logo * (1 - shot) }}>
        <div style={{ textAlign: "center", transform: `scale(${0.9 + logo * 0.1})` }}>
          <div style={{ display: "inline-block" }}><Logo size={96} /></div>
          <div style={{ marginTop: 26, fontFamily: JAKARTA, fontWeight: 700, fontSize: 40, color: C.text }}>Threat news → client-ready action</div>
          <div style={{ marginTop: 12, fontFamily: INTER, fontSize: 26, color: C.muted }}>No client telemetry required</div>
        </div>
      </div>
      <div style={{ position: "absolute", inset: 0, borderRadius: 14, overflow: "hidden", border: `1px solid ${C.line}`, opacity: shot,
        transform: `scale(${0.96 + shot * 0.04})`, boxShadow: "0 30px 80px rgba(0,0,0,0.55)" }}>
        <Img src={staticFile("shots/dashboard_top.png")} style={{ width: "100%", height: "100%", objectFit: "cover" }} />
      </div>
    </div>
  );
}

/** Chapter 10: value pillars and what unlocks full production mode. */
export function ClosingGraphic() {
  const frame = useCurrentFrame();
  const { fps } = useVideoConfig();
  const t = frame / fps;
  const f = facts as any;
  const pillars = [
    { title: "One sourced record", body: "Every claim cited, rated A1–D4, reviewed by a person." },
    { title: "Every client sector", body: `Relevance scored for each client's industry: ${f.pulse.sector_label} and more.` },
    { title: "Every audience", body: `CISO brief, SOC hunt pack, IT advisory, and queries for ${f.pulse.dialects} tools.` },
  ];
  const s = L.screen;
  return (
    <div style={{ position: "absolute", left: s.x, top: s.y, width: s.w, height: s.h, display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center" }}>
      <div style={{ opacity: interpolate(t, [1.6, 2.4], [0, 1], clamp) }}><Logo size={80} /></div>
      <div style={{ marginTop: 50, display: "flex", gap: 26 }}>
        {pillars.map((p, i) => {
          const o = interpolate(t, [2.6 + i * 0.8, 3.3 + i * 0.8], [0, 1], clamp);
          return (
            <div key={p.title} style={{ width: 400, padding: "30px 30px 34px", borderRadius: 18, background: C.panel, border: `1px solid ${C.line}`,
              opacity: o, transform: `translateY(${(1 - o) * 18}px)` }}>
              <div style={{ height: 4, width: 56, borderRadius: 2, background: [C.lead, C.accent, C.warning][i] }} />
              <div style={{ marginTop: 20, fontFamily: JAKARTA, fontWeight: 800, fontSize: 36, color: C.text }}>{p.title}</div>
              <div style={{ marginTop: 12, fontFamily: INTER, fontSize: 23, lineHeight: 1.45, color: C.muted }}>{p.body}</div>
            </div>
          );
        })}
      </div>
      <div style={{ marginTop: 44, opacity: interpolate(t, [6, 7], [0, 1], clamp), fontFamily: INTER, fontSize: 24, color: C.muted, textAlign: "center", lineHeight: 1.6 }}>
        Runs today with no client data · set <span style={{ fontFamily: "monospace", color: C.text, background: C.bg2, padding: "2px 10px", borderRadius: 6 }}>ANTHROPIC_API_KEY</span> for live AI synthesis
        <br />Telemetry connectors are planned next
      </div>
    </div>
  );
}
