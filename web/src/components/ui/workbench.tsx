"use client";

import clsx from "clsx";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { Drawer } from "./overlay";

/** Selected item id kept in the URL (?item=…), so a selection can be linked and Back works. */
export function useSelection(key = "item"): [string | null, (id: string | null) => void] {
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const urlValue = params.get(key);
  // Local state answers immediately (fast j/k presses); the URL catches up and stays the source of truth on load/back.
  const [value, setValue] = useState<string | null>(urlValue);
  useEffect(() => setValue(urlValue), [urlValue]);
  const set = useCallback((id: string | null) => {
    setValue(id);
    const p = new URLSearchParams(params.toString());
    if (id) p.set(key, id);
    else p.delete(key);
    const q = p.toString();
    router.replace(q ? `${pathname}?${q}` : pathname, { scroll: false });
  }, [params, router, pathname, key]);
  return [value, set];
}

function useWide(query = "(min-width: 1024px)") {
  const [wide, setWide] = useState(true);
  useEffect(() => {
    const m = window.matchMedia(query);
    const on = () => setWide(m.matches);
    on();
    m.addEventListener("change", on);
    return () => m.removeEventListener("change", on);
  }, [query]);
  return wide;
}

/**
 * Master-detail workbench (38 % list rail / 62 % detail pane) for triage without page loads.
 * Wide screens: the detail pane is sticky and scrolls on its own. Below 1024 px: list only, detail in a slide-over.
 * j / k (or ↓ / ↑) move the selection through `ids`.
 */
export function Workbench({ ids, selected, onSelect, list, detail, detailTitle, empty }:
  { ids: string[]; selected: string | null; onSelect: (id: string | null) => void;
    /** Rendered with the id shown in the detail pane (on wide screens the first item when nothing is selected). */
    list: (current: string | null) => React.ReactNode; detail: (id: string) => React.ReactNode;
    detailTitle?: (id: string) => React.ReactNode; empty?: React.ReactNode }) {
  const wide = useWide();
  const valid = selected && ids.includes(selected) ? selected : null;
  const current = valid ?? (wide ? ids[0] ?? null : null);
  const currentRef = useRef(current);
  currentRef.current = current;

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT" || t.isContentEditable || e.ctrlKey || e.metaKey || e.altKey) return;
      if (!["j", "k", "ArrowDown", "ArrowUp"].includes(e.key) || !ids.length) return;
      if (document.querySelector('[role="dialog"]')) return;
      e.preventDefault();
      const cur = currentRef.current;
      const i = cur ? ids.indexOf(cur) : -1;
      const next = e.key === "j" || e.key === "ArrowDown" ? Math.min(ids.length - 1, i + 1) : Math.max(0, i - 1);
      currentRef.current = ids[next];  // several presses can land before the next render
      onSelect(ids[next]);
      document.getElementById(`wb-${ids[next]}`)?.scrollIntoView({ block: "nearest" });
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [ids, onSelect]);

  if (!wide) {
    return (
      <>
        <div className="space-y-2">{list(current)}</div>
        <Drawer open={!!current} onClose={() => onSelect(null)} title={current && detailTitle ? detailTitle(current) : "Details"} width={720}>
          {current && detail(current)}
        </Drawer>
      </>
    );
  }
  return (
    <div className="grid grid-cols-[minmax(0,38fr)_minmax(0,62fr)] items-start gap-4">
      <div className="min-w-0 space-y-2" role="listbox" aria-label="Items">{list(current)}</div>
      <div className="sticky top-[72px] max-h-[calc(100vh-88px)] min-w-0 overflow-y-auto rounded-md">
        {current ? detail(current) : (empty ?? <div className="rounded-md border border-dashed border-line-strong p-8 text-center text-fg-muted">Select an item</div>)}
      </div>
    </div>
  );
}

/** One row in the workbench list rail. */
export function WorkbenchItem({ id, active, onSelect, children, className }:
  { id: string; active: boolean; onSelect: (id: string) => void; children: React.ReactNode; className?: string }) {
  return (
    <button id={`wb-${id}`} type="button" role="option" aria-selected={active} onClick={() => onSelect(id)}
      className={clsx("relative block w-full min-w-0 rounded-md border px-3 py-2.5 text-left transition-colors duration-[var(--motion-instant)]",
        active ? "border-accent bg-accent-soft" : "border-line bg-surface hover:border-line-hover hover:bg-subtle", className)}>
      {active && <span aria-hidden className="absolute top-2 bottom-2 left-0 w-[3px] rounded-r bg-accent" />}
      {children}
    </button>
  );
}
