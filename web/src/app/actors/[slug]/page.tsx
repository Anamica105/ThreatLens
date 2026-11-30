"use client";

import { useParams, useRouter } from "next/navigation";
import { useEffect } from "react";
import { useWsHref } from "@/components/providers";
import { Spinner } from "@/components/ui/feedback";
import { get } from "@/lib/api";

/** /actors/:slug → the actor (or malware) dossier. Accepts an id, name or alias in any case. */
export default function ActorSlug() {
  const { slug } = useParams<{ slug: string }>();
  const router = useRouter();
  const wsHref = useWsHref();
  useEffect(() => {
    const norm = (v: string) => v.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    const key = norm(decodeURIComponent(slug));
    const q = key.replace(/-/g, " ");
    (async () => {
      try {
        const actors = await get<{ items: { id: string; name: string; aliases?: string[] }[] }>("/api/library/actors?page_size=500");
        const a = actors.items.find((x) => norm(x.id) === key || norm(x.name) === key || (x.aliases ?? []).some((y) => norm(y) === key));
        if (a) return router.replace(wsHref(`/library/actors/${a.id}`));
        const mal = await get<{ items: { id: string; name: string }[] }>("/api/library/malware?page_size=500");
        const m = mal.items.find((x) => norm(x.id) === key || norm(x.name) === key);
        router.replace(wsHref(m ? `/library/malware/${m.id}` : `/library/actors?q=${encodeURIComponent(q)}`));
      } catch {
        router.replace(wsHref(`/library/actors?q=${encodeURIComponent(q)}`));
      }
    })();
  }, [slug, router, wsHref]);
  return <div className="grid h-64 place-items-center"><Spinner size={24} /></div>;
}
