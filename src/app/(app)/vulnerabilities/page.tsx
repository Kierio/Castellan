import Link from "next/link";
import {
  Badge,
  Card,
  EmptyState,
  PageHeader,
  Pagination,
  SeverityBadge,
  Table,
  Td,
  Th,
  buttonClass,
  inputClass,
} from "@/components/ui";
import { JiraRef, KevBadge, SlaBadge, VulnTabs } from "@/components/vuln-bits";
import { one, pageNumber, withParams, type SearchParams } from "@/lib/page-types";
import { getVulnTabCounts, listVulnerabilities } from "@/server/data/vulns";

export const metadata = { title: "Vulnerabilities" };

export default async function VulnerabilitiesPage({ searchParams }: { searchParams: SearchParams }) {
  const sp = await searchParams;
  const filters = {
    q: one(sp.q),
    severity: one(sp.severity),
    kev: one(sp.kev) === "1",
    sla: one(sp.sla),
    unassigned: one(sp.unassigned) === "1",
  };
  const page = pageNumber(sp.page);
  const [{ rows, total, pageCount, now }, counts] = await Promise.all([
    listVulnerabilities(filters, page),
    getVulnTabCounts(),
  ]);
  const filtered = Boolean(filters.q || filters.severity || filters.kev || filters.sla || filters.unassigned);

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        description="Open findings from Tenable, grouped by vulnerability and ordered by what to fix first: exploited in the wild, then severity, then Tenable's priority rating."
      />
      <VulnTabs current="vulnerabilities" counts={counts} />

      <form method="get" className="no-print mb-4 flex flex-wrap items-end gap-3">
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-ink-2">Search</span>
          <input
            name="q"
            defaultValue={filters.q}
            placeholder="Name, CVE or plugin ID"
            className={`${inputClass} w-64`}
          />
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-ink-2">Severity</span>
          <select name="severity" defaultValue={filters.severity ?? ""} className={`${inputClass} w-44`}>
            <option value="">All severities</option>
            <option value="3plus">Critical and high</option>
            <option value="4">Critical</option>
            <option value="3">High</option>
            <option value="2">Medium</option>
            <option value="1">Low</option>
          </select>
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-ink-2">SLA</span>
          <select name="sla" defaultValue={filters.sla ?? ""} className={`${inputClass} w-40`}>
            <option value="">Any</option>
            <option value="breached">Past SLA</option>
            <option value="due_soon">Due soon</option>
          </select>
        </label>
        <label className="flex h-9 items-center gap-2 text-sm">
          <input type="checkbox" name="kev" value="1" defaultChecked={filters.kev} /> Exploited in the wild
        </label>
        <label className="flex h-9 items-center gap-2 text-sm">
          <input type="checkbox" name="unassigned" value="1" defaultChecked={filters.unassigned} /> No remediation raised
        </label>
        <button type="submit" className={buttonClass("secondary")}>
          Apply
        </button>
        {filtered && (
          <Link href="/vulnerabilities" className={buttonClass("ghost")}>
            Clear
          </Link>
        )}
      </form>

      <Card flush>
        {rows.length === 0 ? (
          <EmptyState title={filtered ? "Nothing matches these filters" : "No open vulnerabilities"}>
            {filtered ? "Try clearing a filter." : "Findings appear here after the next Tenable sync."}
          </EmptyState>
        ) : (
          <>
            <Table>
              <thead>
                <tr>
                  <Th>Vulnerability</Th>
                  <Th>Severity</Th>
                  <Th align="right">VPR</Th>
                  <Th align="right">Assets</Th>
                  <Th>SLA</Th>
                  <Th>Remediation</Th>
                </tr>
              </thead>
              <tbody>
                {rows.map((v) => (
                  <tr key={v.id} className="hover:bg-wash">
                    <Td className="max-w-md">
                      <Link href={`/vulnerabilities/${v.id}`} className="font-medium hover:underline">
                        {v.name}
                      </Link>
                      <span className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-ink-2">
                        {v.kev === 1 && <KevBadge ransomware={v.kevRansomware === 1} />}
                        {v.kev !== 1 && v.exploitAvailable === 1 && <Badge tone="serious">Exploit available</Badge>}
                        {v.cves.slice(0, 2).join(", ")}
                        {v.cves.length > 2 && ` +${v.cves.length - 2}`}
                      </span>
                    </Td>
                    <Td>
                      <SeverityBadge severity={v.severity} />
                    </Td>
                    <Td align="right">{v.vpr != null ? v.vpr.toFixed(1) : "–"}</Td>
                    <Td align="right">{v.openCount}</Td>
                    <Td>
                      {v.breached > 0 ? (
                        <Badge tone="critical">
                          {v.breached} past SLA
                        </Badge>
                      ) : (
                        <SlaBadge dueAt={v.nextDue} now={now} excepted={v.nextDue == null && v.excepted > 0} />
                      )}
                    </Td>
                    <Td>
                      {v.remediation ? (
                        <span className="text-sm">
                          <Link href={`/vulnerabilities/${v.id}#remediation`} className="hover:underline">
                            {v.remediation.ref}
                          </Link>
                          <span className="block text-xs">
                            <JiraRef
                              jiraKey={v.remediation.jiraKey}
                              url={v.remediation.jiraUrl}
                              status={v.remediation.jiraStatus}
                            />
                          </span>
                        </span>
                      ) : (
                        <span className="text-muted">None</span>
                      )}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination
              page={page}
              pageCount={pageCount}
              total={total}
              hrefFor={(p) => withParams("/vulnerabilities", sp, { page: p })}
            />
          </>
        )}
      </Card>
    </>
  );
}
