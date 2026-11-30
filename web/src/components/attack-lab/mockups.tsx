"use client";

import clsx from "clsx";
import { AlertTriangle, ArrowRight, Download, FileWarning, Lock, Mail, ShieldCheck, Smartphone } from "lucide-react";
import type { Flag, VisualMockup } from "@/lib/attack-lab";

/** Text with every flagged substring marked in red and numbered (numbers match the legend under the mockup). */
function Marked({ text, flags, start }: { text: string; flags: Flag[]; start: number }) {
  if (!flags.length || !text) return <>{text}</>;
  const hits: { at: number; len: number; n: number }[] = [];
  flags.forEach((f, i) => {
    const at = text.indexOf(f.match);
    if (at >= 0 && f.match) hits.push({ at, len: f.match.length, n: start + i });
  });
  hits.sort((a, b) => a.at - b.at);
  const out: React.ReactNode[] = [];
  let pos = 0;
  for (const h of hits) {
    if (h.at < pos) continue;
    out.push(text.slice(pos, h.at));
    out.push(
      <mark key={h.n} className="rounded-[3px] bg-danger-soft px-0.5 text-danger outline outline-1 outline-[var(--danger-border)]">
        {text.slice(h.at, h.at + h.len)}<sup className="ml-0.5 font-sans text-[9px] font-bold">{h.n}</sup>
      </mark>,
    );
    pos = h.at + h.len;
  }
  out.push(text.slice(pos));
  return <>{out}</>;
}

/** Flags for one target, with their global numbers. */
function pick(flags: Flag[], target: string, all: Flag[]) {
  const fs = flags.filter((f) => f.target === target);
  return { fs, start: fs.length ? all.indexOf(fs[0]) + 1 : 1 };
}

function Legend({ flags }: { flags: Flag[] }) {
  if (!flags.length) return null;
  return (
    <ol className="space-y-1 border-t border-line bg-danger-soft/40 px-3 py-2 text-caption">
      {flags.map((f, i) => (
        <li key={i} className="flex gap-2">
          <span className="grid size-4 shrink-0 place-items-center rounded-full bg-danger text-[10px] font-bold text-white">{i + 1}</span>
          <span><span className="font-semibold text-danger">Giveaway:</span> {f.why}</span>
        </li>
      ))}
    </ol>
  );
}

function Frame({ title, icon, children, flags }: { title: string; icon?: React.ReactNode; children: React.ReactNode; flags?: Flag[] }) {
  return (
    <figure className="overflow-hidden rounded-md border border-line bg-surface">
      <figcaption className="flex items-center gap-1.5 border-b border-line px-3 py-1.5 text-caption font-semibold text-fg-muted [&_svg]:size-3.5">{icon}{title}</figcaption>
      {children}
      <Legend flags={flags ?? []} />
    </figure>
  );
}

export function Mockup({ m }: { m: VisualMockup }) {
  switch (m.kind) {
    case "browser": {
      const flags: Flag[] = m.url_flag ? [{ target: "url", match: m.url_flag, why: m.url_why ?? "This is not the site the user thinks it is" }] : [];
      return (
        <Frame title="What the user sees" icon={<ShieldCheck />} flags={flags}>
          <div className="bg-subtle">
            <div className="flex items-center gap-2 px-3 py-2">
              <span className="flex gap-1">{["#ff5f57", "#febc2e", "#28c840"].map((c) => <span key={c} className="size-2.5 rounded-full" style={{ background: c }} />)}</span>
              <div className="flex min-w-0 flex-1 items-center gap-1.5 rounded-full border border-line bg-surface px-3 py-1 font-mono text-mono-sm">
                <Lock className="size-3 shrink-0 text-success" />
                <span className="truncate"><Marked text={m.url} flags={flags} start={1} /></span>
              </div>
            </div>
            <div className="mx-3 mb-3 rounded-sm border border-line bg-[#ffffff] p-4 text-[#1f2937]">
              <div className="mb-1 text-[11px] text-[#6b7280]">{m.title}</div>
              <div className="text-[16px] font-semibold">{m.body.heading}</div>
              {m.body.type === "captcha" ? (
                <div className="mt-3 space-y-3">
                  <div className="flex items-center gap-3 rounded border border-[#d1d5db] bg-[#f9fafb] px-3 py-2.5">
                    <span className="size-5 rounded-sm border-2 border-[#9ca3af] bg-white" />
                    <span className="text-[13px]">{m.body.button ?? "I'm not a robot"}</span>
                    <span className="ml-auto text-[9px] leading-tight text-[#6b7280]">reCAPTCHA<br />Privacy · Terms</span>
                  </div>
                  <ol className="rounded border border-[#fcd34d] bg-[#fffbeb] px-3 py-2 text-[13px] font-semibold">{m.body.lines.map((l) => <li key={l}>{l}</li>)}</ol>
                </div>
              ) : m.body.type === "login" ? (
                <div className="mt-3 space-y-2">
                  {m.body.lines.map((l) => <div key={l} className="rounded border border-[#d1d5db] px-2 py-1.5 text-[12px] text-[#6b7280]">{l}</div>)}
                  <div className="rounded bg-[#2563eb] py-1.5 text-center text-[13px] font-semibold text-white">{m.body.button ?? "Sign in"}</div>
                </div>
              ) : (
                <div className="mt-2 space-y-1 text-[13px]">
                  {m.body.lines.map((l) => <div key={l}>{l}</div>)}
                  {m.body.button && <div className="mt-2 inline-flex items-center gap-1.5 rounded bg-[#2563eb] px-3 py-1.5 text-[13px] font-semibold text-white">
                    {m.body.type === "download" && <Download className="size-3.5" />}{m.body.button}</div>}
                </div>
              )}
            </div>
          </div>
        </Frame>
      );
    }
    case "email": {
      const fr = pick(m.flags, "from", m.flags);
      return (
        <Frame title="Email" icon={<Mail />} flags={m.flags}>
          <div className="space-y-1 p-3 text-body-sm">
            <div><span className="text-fg-muted">From </span><Marked text={m.from} flags={fr.fs} start={fr.start} /></div>
            <div className="font-semibold">{m.subject}</div>
            {m.body.map((l, i) => <p key={i}><Marked text={l} flags={pick(m.flags, `line:${i}`, m.flags).fs} start={pick(m.flags, `line:${i}`, m.flags).start} /></p>)}
          </div>
        </Frame>
      );
    }
    case "mobile":
      return (
        <Frame title={m.app} icon={<Smartphone />} flags={m.flags}>
          <div className="flex justify-center bg-subtle py-3">
            <div className="w-[220px] rounded-[22px] border-4 border-[#111827] bg-white p-4 text-[#111827]">
              <div className="font-semibold">{m.screen.heading}</div>
              {m.screen.lines.map((l) => <p key={l} className="mt-1 text-[12px]">{l}</p>)}
              {m.screen.button && <div className="mt-3 rounded bg-[#16a34a] py-1.5 text-center text-[12px] font-semibold text-white">{m.screen.button}</div>}
            </div>
          </div>
        </Frame>
      );
    case "process_tree": {
      const depth = (id: string, d = 0): number => { const p = m.nodes.find((n) => n.id === id)?.parent; return p ? depth(p, d + 1) : d; };
      return (
        <Frame title="Process tree" icon={<AlertTriangle />} flags={m.flags}>
          <ul className="space-y-1 bg-code p-3 font-mono text-mono-sm">
            {m.nodes.map((n) => {
              const { fs, start } = pick(m.flags, n.id, m.flags);
              return (
                <li key={n.id} style={{ paddingLeft: depth(n.id) * 18 }} className={clsx("rounded-sm px-1.5 py-1", n.malicious && "bg-danger-soft/60")}>
                  <div className="flex items-center gap-1.5">
                    {depth(n.id) > 0 && <span className="text-fg-faint">└─</span>}
                    <span className={clsx("font-semibold", n.malicious ? "text-danger" : "text-fg")}>{n.image}</span>
                    {n.user && <span className="text-fg-faint">({n.user})</span>}
                    {n.malicious && <span className="rounded-sm bg-danger px-1 text-[9px] font-bold text-white">SUSPICIOUS</span>}
                  </div>
                  {n.cmd && <div className="ml-5 break-all text-fg-strong"><Marked text={n.cmd} flags={fs} start={start} /></div>}
                </li>
              );
            })}
          </ul>
        </Frame>
      );
    }
    case "http_request": {
      const u = pick(m.flags, "url", m.flags), b = pick(m.flags, "body", m.flags);
      return (
        <Frame title="HTTP request" icon={<ArrowRight />} flags={m.flags}>
          <div className="bg-code p-3 font-mono text-mono-sm break-all">
            <div><span className="font-bold text-accent-text">{m.method}</span> <Marked text={m.url} flags={u.fs} start={u.start} /></div>
            {m.headers.map(([k, v]) => {
              const h = pick(m.flags, `header:${k}`, m.flags);
              return <div key={k}><span className="text-fg-muted">{k}:</span> <Marked text={v} flags={h.fs} start={h.start} /></div>;
            })}
            {m.body && <div className="mt-2 border-t border-line pt-2 whitespace-pre-wrap"><Marked text={m.body} flags={b.fs} start={b.start} /></div>}
          </div>
        </Frame>
      );
    }
    case "log":
      return (
        <Frame title={m.source} flags={m.flags}>
          <div className="space-y-1 bg-code p-3 font-mono text-mono-sm">
            {m.lines.map((l, i) => {
              const p = pick(m.flags, `line:${i}`, m.flags);
              return <div key={i} className="break-all whitespace-pre-wrap"><Marked text={l} flags={p.fs} start={p.start} /></div>;
            })}
          </div>
        </Frame>
      );
    case "file_tree":
      return (
        <Frame title={`Files under ${m.root}`} icon={<FileWarning />}>
          <ul className="space-y-1 bg-code p-3 font-mono text-mono-sm">
            {m.entries.map((e) => (
              <li key={e.path} className={clsx("flex flex-wrap items-center gap-2", e.malicious && "text-danger")}>
                <span>{e.malicious ? "⚠" : "·"} {e.path}</span>
                {e.note && <span className="font-sans text-caption text-fg-muted">{e.note}</span>}
              </li>
            ))}
          </ul>
        </Frame>
      );
    case "network":
      return (
        <Frame title="Network connections">
          <table className="w-full text-mono-sm">
            <tbody>
              {m.flows.map((f, i) => (
                <tr key={i} className={clsx("border-b border-line last:border-0", f.malicious && "bg-danger-soft/50")}>
                  <td className="px-3 py-1.5 font-mono">{f.src}</td><td className="text-fg-muted">→</td>
                  <td className={clsx("px-2 py-1.5 font-mono", f.malicious && "font-semibold text-danger")}>{f.dst}:{f.port}</td>
                  <td className="px-2 text-caption text-fg-muted">{f.proto}{f.bytes ? ` · ${f.bytes}` : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Frame>
      );
  }
}
