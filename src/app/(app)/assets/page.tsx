import Link from "next/link";
import { ExternalLink } from "lucide-react";
import {
  Badge,
  Card,
  EmptyState,
  PageHeader,
  Pagination,
  SeverityBadge,
  StatTile,
  TabLinks,
  Table,
  Td,
  Th,
  buttonClass,
  inputClass,
} from "@/components/ui";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { titleCase } from "@/lib/format";
import { one, pageNumber, withParams, type SearchParams } from "@/lib/page-types";
import { getAzurePosture, getCoverageGaps, listAssets, type AssetListRow } from "@/server/data/assets";

export const metadata = { title: "Assets" };

/** Which tools can see this device. Present sources are named; missing ones are struck through. */
function Sources({ a }: { a: AssetListRow }) {
  const sources: [string, string | null][] = [
    [a.scannerLabel, a.scannerId],
    ["Defender", a.defenderId],
    ["Auvik", a.auvikId],
    ["Azure", a.azureId],
  ];
  return (
    <span className="flex flex-wrap gap-1 text-xs">
      {sources
        .filter(([label, id]) => id || label !== "Azure")
        .map(([label, id]) => (
          <span
            key={label}
            className={id ? "rounded bg-wash px-1.5 py-0.5 text-ink" : "px-1.5 py-0.5 text-muted line-through"}
            title={id ? `Seen by ${label}` : `Not seen by ${label}`}
          >
            {label}
          </span>
        ))}
    </span>
  );
}

function AssetTable({ rows, showVulns = true }: { rows: AssetListRow[]; showVulns?: boolean }) {
  return (
    <Table>
      <thead>
        <tr>
          <Th>Asset</Th>
          <Th>Type</Th>
          <Th>Seen by</Th>
          {showVulns && <Th align="right">Critical</Th>}
          {showVulns && <Th align="right">High</Th>}
          {showVulns && <Th align="right">All open</Th>}
        </tr>
      </thead>
      <tbody>
        {rows.map((a) => (
          <tr key={a.id} className="hover:bg-wash">
            <Td>
              <Link href={`/assets/${a.id}`} className="font-medium hover:underline">
                {a.hostname}
              </Link>
              <span className="block text-xs text-ink-2">{[a.ip, a.os].filter(Boolean).join(" · ") || "–"}</span>
            </Td>
            <Td className="whitespace-nowrap">
              {titleCase(a.type)}
              {(a.criticality === "high" || a.criticality === "critical") && (
                <span className="mt-0.5 block">
                  <Badge tone={a.criticality === "critical" ? "critical" : "serious"}>
                    {titleCase(a.criticality)} criticality
                  </Badge>
                </span>
              )}
            </Td>
            <Td>
              <Sources a={a} />
            </Td>
            {showVulns && <Td align="right">{a.critical || "–"}</Td>}
            {showVulns && <Td align="right">{a.high || "–"}</Td>}
            {showVulns && <Td align="right">{a.openTotal || "–"}</Td>}
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

export default async function AssetsPage({ searchParams }: { searchParams: SearchParams }) {
  const sp = await searchParams;
  const view = one(sp.view) ?? "all";
  return (
    <>
      <PageHeader
        title="Assets"
        description="Every device and VM that the vulnerability scanner, Defender, Auvik or Azure knows about, merged by hostname."
      />
      <TabLinks
        current={view}
        tabs={[
          { key: "all", label: "All assets", href: "/assets" },
          { key: "gaps", label: "Coverage gaps", href: "/assets?view=gaps" },
          { key: "azure", label: "Azure recommendations", href: "/assets?view=azure" },
        ]}
      />
      {view === "gaps" ? <Gaps /> : view === "azure" ? <Azure /> : <All sp={sp} />}
    </>
  );
}

async function All({ sp }: { sp: Record<string, string | string[] | undefined> }) {
  const filters = { q: one(sp.q), type: one(sp.type) };
  const page = pageNumber(sp.page);
  const { rows, total, pageCount } = await listAssets(filters, page);
  return (
    <>
      <form method="get" className="no-print mb-4 flex flex-wrap items-end gap-3">
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-ink-2">Search</span>
          <input name="q" defaultValue={filters.q} placeholder="Name, IP, OS or owner" className={`${inputClass} w-64`} />
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-ink-2">Type</span>
          <select name="type" defaultValue={filters.type ?? ""} className={`${inputClass} w-44`}>
            <option value="">All types</option>
            {["workstation", "server", "network", "cloud", "printer", "mobile", "other"].map((t) => (
              <option key={t} value={t}>
                {titleCase(t)}
              </option>
            ))}
          </select>
        </label>
        <button type="submit" className={buttonClass("secondary")}>
          Apply
        </button>
        {(filters.q || filters.type) && (
          <Link href="/assets" className={buttonClass("ghost")}>
            Clear
          </Link>
        )}
      </form>
      <Card flush>
        {rows.length === 0 ? (
          <EmptyState title="No assets found">Assets appear after the first sync of any source.</EmptyState>
        ) : (
          <>
            <AssetTable rows={rows} />
            <Pagination page={page} pageCount={pageCount} total={total} hrefFor={(p) => withParams("/assets", sp, { page: p })} />
          </>
        )}
      </Card>
    </>
  );
}

async function Gaps() {
  const gaps = await getCoverageGaps();
  const names = (ids: string[]) => ids.map((id) => SOURCE_LABEL[id] ?? id).join(", ");
  return (
    <div className="space-y-4">
      {(gaps.caveats.demo.length > 0 || gaps.caveats.failing.length > 0) && (
        <p className="rounded-md bg-warning-wash px-3 py-2 text-xs">
          Treat this view with care:{" "}
          {gaps.caveats.demo.length > 0 && <>{names(gaps.caveats.demo)} on demo data. </>}
          {gaps.caveats.failing.length > 0 && <>{names(gaps.caveats.failing)} failing to sync. </>}
          Gaps are only meaningful when every source is live and current.
        </p>
      )}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <StatTile label={`Not scanned by ${gaps.scanner}`} value={gaps.notScanned.length} sub={`of ${gaps.total} known assets`}
          tone={gaps.notScanned.length ? "serious" : "good"} />
        <StatTile label="Computers without Defender" value={gaps.noEdr.length} sub="workstations, servers and cloud VMs"
          tone={gaps.noEdr.length ? "serious" : "good"} />
        <StatTile label="Seen only on the network" value={gaps.networkOnly.length} sub="no scanner, no agent, not in Azure"
          tone={gaps.networkOnly.length ? "warning" : "good"} />
      </div>

      <Card title="Seen only on the network" description="Auvik sees these devices but nothing else does. Find out what they are and who owns them." flush>
        {gaps.networkOnly.length ? <AssetTable rows={gaps.networkOnly} showVulns={false} /> : <EmptyState title="None" />}
      </Card>
      <Card title="Computers without Defender" description="Workstations, servers and VMs with no onboarded Defender for Endpoint agent." flush>
        {gaps.noEdr.length ? <AssetTable rows={gaps.noEdr} showVulns={false} /> : <EmptyState title="None" />}
      </Card>
      <Card title={`Not scanned by ${gaps.scanner}`} description="Known to another tool but absent from vulnerability scans, so their weaknesses are invisible here." flush>
        {gaps.notScanned.length ? <AssetTable rows={gaps.notScanned} showVulns={false} /> : <EmptyState title="None" />}
      </Card>
    </div>
  );
}

async function Azure() {
  const { items, score } = await getAzurePosture();
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <StatTile
          label="Defender for Cloud secure score"
          value={score && score.max > 0 ? `${Math.round((score.current / score.max) * 100)}%` : "–"}
          sub={score ? `${Math.round(score.current)} of ${Math.round(score.max)} points` : "No reading yet"}
        />
        <StatTile label="Open recommendations" value={items.length} />
        <StatTile label="High severity" value={items.filter((i) => i.severity >= 3).length}
          tone={items.some((i) => i.severity >= 3) ? "serious" : "good"} />
      </div>
      <Card flush>
        {items.length === 0 ? (
          <EmptyState title="No open recommendations">Nothing unhealthy was reported by Defender for Cloud.</EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Recommendation</Th>
                <Th>Severity</Th>
                <Th>Affected resources</Th>
                <Th />
              </tr>
            </thead>
            <tbody>
              {items.map((i) => (
                <tr key={i.id}>
                  <Td className="max-w-xl font-medium">{i.title}</Td>
                  <Td>
                    <SeverityBadge severity={i.severity} />
                  </Td>
                  <Td className="text-ink-2">
                    {(i.detail.resources ?? []).slice(0, 4).join(", ")}
                    {(i.detail.count ?? 0) > 4 && ` +${(i.detail.count ?? 0) - 4} more`}
                  </Td>
                  <Td>
                    {i.url && /^https:\/\//i.test(i.url) && (
                      <a href={i.url} target="_blank" rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 whitespace-nowrap text-xs text-accent-ink hover:underline">
                        Azure portal <ExternalLink className="size-3" aria-hidden />
                      </a>
                    )}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}
