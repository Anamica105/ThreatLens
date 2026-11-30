"use client";

import { useSearchParams } from "next/navigation";
import { Suspense } from "react";
import { Page, PageHeader } from "@/components/ui/layout";
import { ZeroDayFastTrack } from "@/components/zeroday/fast-track";

function Inner() {
  const sp = useSearchParams();
  const initial = { cve: sp.get("cve") ?? "", product: sp.get("product") ?? "", description: sp.get("description") ?? "" };
  return <ZeroDayFastTrack initial={initial} autoRun />;
}

/** ⚡ Zero-Day Fast-Track (also embedded in Research → New; Threat Radar cards link here with ?cve=). */
export default function ZeroDayPage() {
  return (
    <Page>
      <PageHeader crumbs={[{ label: "Research", href: "/research" }, { label: "Zero-Day Fast-Track" }]} title="Zero-Day Fast-Track"
        description="A CVE or a product and description in, an action card out: exploitation status, client exposure, workarounds, compromise checks and ready-to-copy queries." />
      <Suspense><Inner /></Suspense>
    </Page>
  );
}
