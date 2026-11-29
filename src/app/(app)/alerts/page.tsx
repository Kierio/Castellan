import Link from "next/link";
import {
  Badge,
  Card,
  EmptyState,
  PageHeader,
  Pagination,
  SeverityBadge,
  TabLinks,
  Table,
  Td,
  Th,
  buttonClass,
  inputClass,
} from "@/components/ui";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { relativeTime, titleCase } from "@/lib/format";
import { one, pageNumber, withParams, type SearchParams } from "@/lib/page-types";
import { listAlerts } from "@/server/data/alerts";

export const metadata = { title: "Alerts" };

export default async function AlertsPage({ searchParams }: { searchParams: SearchParams }) {
  const sp = await searchParams;
  const filters = { triage: one(sp.triage), source: one(sp.source), severity: one(sp.severity), q: one(sp.q) };
  const page = pageNumber(sp.page);
  const { rows, total, pageCount, counts, triage } = await listAlerts(filters, page);
  const tabHref = (key: string) => withParams("/alerts", sp, { triage: key === "new" ? undefined : key, page: undefined });

  return (
    <>
      <PageHeader
        title="Alerts"
        description="One queue for Defender XDR, Defender for Cloud, Entra ID and Auvik. Triage here; the original stays in its own portal."
      />
      <TabLinks
        current={triage}
        tabs={[
          { key: "new", label: "New", href: tabHref("new"), count: counts.new },
          { key: "investigating", label: "Investigating", href: tabHref("investigating"), count: counts.investigating },
          { key: "closed", label: "Closed", href: tabHref("closed"), count: counts.closed },
          { key: "all", label: "All", href: tabHref("all") },
        ]}
      />

      <form method="get" className="no-print mb-4 flex flex-wrap items-end gap-3">
        {triage !== "new" && <input type="hidden" name="triage" value={triage} />}
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-ink-2">Search</span>
          <input name="q" defaultValue={filters.q} placeholder="Title, device or user" className={`${inputClass} w-64`} />
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-ink-2">Source</span>
          <select name="source" defaultValue={filters.source ?? ""} className={`${inputClass} w-48`}>
            <option value="">All sources</option>
            <option value="defender">Defender XDR</option>
            <option value="azure">Defender for Cloud</option>
            <option value="entra">Entra ID</option>
            <option value="auvik">Auvik</option>
          </select>
        </label>
        <label className="flex h-9 items-center gap-2 text-sm">
          <input type="checkbox" name="severity" value="3plus" defaultChecked={filters.severity === "3plus"} /> High and
          critical only
        </label>
        <button type="submit" className={buttonClass("secondary")}>
          Apply
        </button>
        {(filters.q || filters.source || filters.severity) && (
          <Link href={tabHref(triage)} className={buttonClass("ghost")}>
            Clear
          </Link>
        )}
      </form>

      <Card flush>
        {rows.length === 0 ? (
          <EmptyState title={triage === "new" ? "The queue is clear" : "Nothing in this view"}>
            {triage === "new" ? "No new alerts are waiting for triage." : "Try another tab or clear the filters."}
          </EmptyState>
        ) : (
          <>
            <Table>
              <thead>
                <tr>
                  <Th>Alert</Th>
                  <Th>Severity</Th>
                  <Th>Source</Th>
                  <Th>First seen</Th>
                  <Th>Triage</Th>
                </tr>
              </thead>
              <tbody>
                {rows.map((a) => (
                  <tr key={a.id} className="hover:bg-wash">
                    <Td className="max-w-lg">
                      <Link href={`/alerts/${a.id}`} className="font-medium hover:underline">
                        {a.title}
                      </Link>
                      <span className="block text-xs text-ink-2">
                        {[a.entity, a.category].filter(Boolean).join(" · ") || "–"}
                      </span>
                    </Td>
                    <Td>
                      <SeverityBadge severity={a.severity} />
                    </Td>
                    <Td className="whitespace-nowrap">
                      {SOURCE_LABEL[a.source] ?? a.source}
                      {a.sourceStatus && <span className="block text-xs text-ink-2">{titleCase(a.sourceStatus)}</span>}
                    </Td>
                    <Td className="whitespace-nowrap">{relativeTime(a.firstSeen)}</Td>
                    <Td>
                      {a.triage === "new" ? (
                        <Badge tone="accent">New</Badge>
                      ) : a.triage === "investigating" ? (
                        <Badge tone="warning">Investigating</Badge>
                      ) : (
                        <Badge>{a.resolution ? titleCase(a.resolution) : "Closed"}</Badge>
                      )}
                      <span className="mt-0.5 block text-xs text-ink-2">
                        {a.incidentRef ? (
                          <Link href={`/incidents/${a.incidentId}`} className="hover:underline">
                            {a.incidentRef}
                          </Link>
                        ) : (
                          a.assignee
                        )}
                      </span>
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination page={page} pageCount={pageCount} total={total} hrefFor={(p) => withParams("/alerts", sp, { page: p })} />
          </>
        )}
      </Card>
    </>
  );
}
