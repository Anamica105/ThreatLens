"use client";

import Link from "next/link";
import { useApp } from "@/components/providers";
import { Pill } from "@/components/ui/badges";
import { Page, PageHeader } from "@/components/ui/layout";
import { DIALECT_LABEL, SECTOR_LABEL } from "@/lib/sectors";

/** Settings → Clients: inventory overview per client workspace. */
export default function ClientsList() {
  const { workspaces } = useApp();
  return (
    <Page>
      <PageHeader crumbs={[{ label: "Settings", href: "/settings" }, { label: "Clients" }]} title="Clients"
        description="Sector-first: a sector, region and query dialect are all ThreatLens needs to rank threats and build hunt packs. An inventory is optional and only upgrades Threat Radar to verified exposure and readiness." />
      <div className="overflow-x-auto rounded-md border border-line bg-surface">
        <table className="tl-table tl-comfortable w-full">
          <thead><tr><th>Client</th><th>Sector</th><th>Region</th><th>Dialect</th><th>Optional inventory</th><th className="num">Domains</th><th className="num">Hostnames</th><th className="num">Technologies</th><th className="num">Log sources</th><th>Updated</th></tr></thead>
          <tbody>
            {workspaces.map((w) => {
              const e = w.environment;
              return (
                <tr key={w.id}>
                  <td><Link href={`/settings/clients/${w.id}`} className="flex items-center gap-2 font-semibold hover:underline"><span className="size-2 rounded-full" style={{ background: w.color }} />{w.name}</Link></td>
                  <td>{w.sector ? SECTOR_LABEL[w.sector] : <span className="text-warning">Not set</span>}</td>
                  <td>{w.region ?? "—"}</td>
                  <td>{w.dialect ? DIALECT_LABEL[w.dialect] : "—"}</td>
                  <td>{!e ? <Pill tone="muted">None (sector-only)</Pill> : e.inventory_complete ? <Pill tone="success">Complete</Pill> : <Pill tone="warning">Incomplete</Pill>}</td>
                  <td className="num">{e?.domains?.length ?? 0}</td>
                  <td className="num">{e?.hostnames?.length ?? 0}</td>
                  <td className="num">{e?.tech_stack?.length ?? 0}</td>
                  <td className="num">{e?.log_sources?.length ?? 0}</td>
                  <td className="text-fg-muted">{e?.inventory_updated ?? "—"}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </Page>
  );
}
