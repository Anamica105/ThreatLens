"use client";

import { Cloud, Database, Globe, KeyRound, Mail, Monitor, Router, Server, Skull, Smartphone, Upload, type LucideIcon } from "lucide-react";
import type { AttackDiagram, Boundary, DiagramEdge, DiagramNode, NodeKind } from "@/lib/attack-lab";

const LANES: { id: Boundary; label: string }[] = [
  { id: "attacker_infra", label: "Attacker infrastructure" },
  { id: "user_device", label: "User device" },
  { id: "internal_network", label: "Internal network" },
  { id: "external", label: "External / impact" },
];
const ICON: Record<NodeKind, LucideIcon> = {
  attacker: Skull, browser: Globe, email: Mail, endpoint: Monitor, server: Server, edge_device: Router, identity: KeyRound,
  database: Database, cloud: Cloud, mobile: Smartphone, exfil: Upload,
};
const LANE_LABEL_W = 112, COL_W = 176, NODE_W = 150, NODE_H = 82, GAP = 12, PAD_TOP = 14;

function wrap(text: string, width = 21, max = 2): string[] {
  const words = text.split(/\s+/);
  const lines: string[] = [];
  let cur = "";
  for (const w of words) {
    if ((cur + " " + w).trim().length > width && cur) { lines.push(cur); cur = w; } else cur = (cur + " " + w).trim();
  }
  if (cur) lines.push(cur);
  if (lines.length > max) { lines.length = max; lines[max - 1] = lines[max - 1].slice(0, width - 1) + "…"; }
  return lines;
}

interface Placed { n: DiagramNode; x: number; y: number }

/** Deterministic layout: lane (row) from the node's boundary, x from its column; nodes sharing a lane+column stack. */
function layout(d: AttackDiagram) {
  const lanes = LANES.filter((l) => d.nodes.some((n) => n.boundary === l.id));
  const stacks = new Map<string, number>();
  const counts = new Map<string, number>();
  for (const n of d.nodes) counts.set(`${n.boundary}:${n.col}`, (counts.get(`${n.boundary}:${n.col}`) ?? 0) + 1);
  const laneDepth = Object.fromEntries(lanes.map((l) => [l.id, Math.max(1, ...d.nodes.filter((n) => n.boundary === l.id).map((n) => counts.get(`${n.boundary}:${n.col}`) ?? 1))]));
  let y = PAD_TOP;
  const laneY: Record<string, { y: number; h: number }> = {};
  for (const l of lanes) {
    const h = laneDepth[l.id] * (NODE_H + GAP) + GAP;
    laneY[l.id] = { y, h };
    y += h + 6;
  }
  const placed: Record<string, Placed> = {};
  for (const n of d.nodes) {
    const k = `${n.boundary}:${n.col}`;
    const i = stacks.get(k) ?? 0;
    stacks.set(k, i + 1);
    placed[n.id] = { n, x: LANE_LABEL_W + 16 + n.col * COL_W, y: laneY[n.boundary].y + GAP + i * (NODE_H + GAP) };
  }
  const maxCol = Math.max(0, ...d.nodes.map((n) => n.col));
  return { lanes, laneY, placed, width: LANE_LABEL_W + 16 + (maxCol + 1) * COL_W + 8, height: y + 36 };
}

function edgePath(a: Placed, b: Placed, bottom: number) {
  if (b.x > a.x) {
    const x1 = a.x + NODE_W, y1 = a.y + NODE_H / 2, x2 = b.x - 4, y2 = b.y + NODE_H / 2;
    const dx = Math.max(30, (x2 - x1) / 2);
    return { d: `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`, mx: (x1 + x2) / 2, my: (y1 + y2) / 2 - 6 };
  }
  if (b.x === a.x) {  // same column, different lane: straight down / up
    const down = b.y > a.y;
    const x = a.x + NODE_W / 2, y1 = down ? a.y + NODE_H : a.y, y2 = down ? b.y - 4 : b.y + NODE_H + 4;
    return { d: `M${x},${y1} L${x},${y2}`, mx: x + 34, my: (y1 + y2) / 2 };
  }
  // Backward (e.g. C2 call-back to attacker infrastructure): loop underneath the diagram.
  const x1 = a.x + NODE_W / 2, y1 = a.y + NODE_H, x2 = b.x + NODE_W / 2, y2 = b.y + NODE_H + 4, yb = bottom - 10;
  return { d: `M${x1},${y1} C${x1},${yb} ${x2},${yb} ${x2},${y2}`, mx: (x1 + x2) / 2, my: yb - 12 };
}

const EDGE_COLOR: Record<DiagramEdge["style"], string> = { attack: "var(--accent)", data: "var(--info)", c2: "var(--danger)" };

export function AttackCycleDiagram({ diagram, stage, onSelect, playing }:
  { diagram: AttackDiagram; stage: number; onSelect: (stage: number) => void; playing?: boolean }) {
  const L = layout(diagram);
  const activeNodes = new Set(diagram.nodes.filter((n) => n.stage === stage).map((n) => n.id));
  // Incoming / outgoing path of the selected step: edges of this stage plus edges touching its nodes.
  const activeEdges = new Set(diagram.edges.filter((e) => e.stage === stage || activeNodes.has(e.to)).map((e) => e.id));
  diagram.edges.filter((e) => activeEdges.has(e.id)).forEach((e) => { activeNodes.add(e.from); activeNodes.add(e.to); });
  const summary = diagram.nodes.filter((n) => n.stage).sort((a, b) => (a.stage ?? 0) - (b.stage ?? 0))
    .map((n) => `Stage ${n.stage}: ${n.label}${n.action ? `, ${n.action}` : ""}`).join(". ");
  return (
    <div className="overflow-x-auto rounded-md border border-line bg-surface">
      <style>{`@keyframes tl-flow { to { stroke-dashoffset: -24; } } .tl-flow { animation: tl-flow 0.9s linear infinite; }
        @media (prefers-reduced-motion: reduce) { .tl-flow { animation: none; } }`}</style>
      <svg viewBox={`0 0 ${L.width} ${L.height}`} width="100%" style={{ minWidth: Math.min(L.width, 600) }} role="group"
        aria-label={`Attack cycle diagram. ${summary}`} className="block">
        <defs>
          {(["attack", "data", "c2", "dim"] as const).map((k) => (
            <marker key={k} id={`tl-arrow-${k}`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
              <path d="M0,0 L10,5 L0,10 z" fill={k === "dim" ? "var(--border-hover)" : EDGE_COLOR[k]} />
            </marker>
          ))}
        </defs>
        {L.lanes.map((l, i) => (
          <g key={l.id}>
            <rect x={0} y={L.laneY[l.id].y} width={L.width} height={L.laneY[l.id].h} rx={6} fill="var(--bg-subtle)" opacity={i % 2 ? 0.35 : 0.7} />
            <text x={12} y={L.laneY[l.id].y + 18} fontSize={10} fontWeight={700} fill="var(--text-tertiary)" style={{ letterSpacing: ".06em", textTransform: "uppercase" }}>
              {l.label.split(" ").map((w, j) => <tspan key={j} x={12} dy={j ? 12 : 0}>{w}</tspan>)}
            </text>
          </g>
        ))}
        {diagram.edges.map((e) => {
          const a = L.placed[e.from], b = L.placed[e.to];
          if (!a || !b) return null;
          const on = activeEdges.has(e.id);
          const p = edgePath(a, b, L.height);
          return (
            <g key={e.id} opacity={on ? 1 : 0.32}>
              <path d={p.d} fill="none" stroke={on ? EDGE_COLOR[e.style] : "var(--border-hover)"} strokeWidth={on ? 2.4 : 1.4}
                strokeDasharray={e.style === "attack" ? (on && playing ? "8 4" : undefined) : e.style === "data" ? "6 4" : "2 4"}
                className={on && playing ? "tl-flow" : undefined} markerEnd={`url(#tl-arrow-${on ? e.style : "dim"})`} />
              {e.label && <text x={p.mx} y={p.my} textAnchor="middle" fontSize={9.5} fill={on ? "var(--text-secondary)" : "var(--text-tertiary)"}>{e.label}</text>}
            </g>
          );
        })}
        {Object.values(L.placed).map(({ n, x, y }) => {
          const Icon = ICON[n.kind] ?? Server;
          const on = activeNodes.has(n.id);
          const sel = n.stage === stage;
          const lines = wrap(n.label);
          return (
            <g key={n.id} transform={`translate(${x},${y})`} opacity={on || !stage ? 1 : 0.45}
              role={n.stage ? "button" : undefined} tabIndex={n.stage ? 0 : -1}
              aria-label={n.stage ? `Stage ${n.stage}: ${n.label}${n.action ? `, ${n.action}` : ""}` : n.label} aria-pressed={n.stage ? sel : undefined}
              onClick={() => n.stage && onSelect(n.stage)} onKeyDown={(ev) => { if (n.stage && (ev.key === "Enter" || ev.key === " ")) { ev.preventDefault(); onSelect(n.stage); } }}
              style={{ cursor: n.stage ? "pointer" : "default", outline: "none" }} className="group">
              <rect width={NODE_W} height={NODE_H} rx={9} fill="var(--bg-surface)" stroke={sel ? "var(--accent)" : n.kind === "attacker" || n.kind === "exfil" ? "var(--danger-border)" : "var(--border-default)"}
                strokeWidth={sel ? 2.4 : 1.2} className="group-focus-visible:[stroke:var(--focus-ring)]" />
              {sel && <rect x={-4} y={-4} width={NODE_W + 8} height={NODE_H + 8} rx={12} fill="none" stroke="var(--accent)" strokeOpacity={0.3} strokeWidth={4} />}
              <rect x={8} y={8} width={24} height={24} rx={6} fill={n.kind === "attacker" || n.kind === "exfil" ? "var(--danger-soft)" : "var(--accent-soft)"} />
              <Icon x={12} y={12} width={16} height={16} color={n.kind === "attacker" || n.kind === "exfil" ? "var(--danger)" : "var(--accent-text)"} strokeWidth={2} />
              {n.stage && (
                <g transform={`translate(${NODE_W - 20},${14})`}>
                  <circle r={10} fill={sel ? "var(--accent)" : "var(--bg-subtle)"} stroke="var(--border-default)" />
                  <text textAnchor="middle" dy={3.5} fontSize={10.5} fontWeight={700} fill={sel ? "#fff" : "var(--text-primary)"}>{n.stage}</text>
                </g>
              )}
              <text x={38} y={18} fontSize={9} fontWeight={600} fill="var(--text-tertiary)" style={{ fontFamily: "var(--font-mono)" }}>{n.techniques.slice(0, 2).join(" ")}</text>
              {lines.map((ln, i) => <text key={i} x={10} y={46 + i * 13} fontSize={11.5} fontWeight={600} fill="var(--text-primary)">{ln}</text>)}
              {n.action && <text x={10} y={NODE_H - 8} fontSize={9.5} fill="var(--text-secondary)">{wrap(n.action, 26, 1)[0]}</text>}
              <title>{`${n.label}${n.action ? ` — ${n.action}` : ""}${n.techniques.length ? ` (${n.techniques.join(", ")})` : ""}`}</title>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
