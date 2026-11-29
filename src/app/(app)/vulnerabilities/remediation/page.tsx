import Link from "next/link";
import { Badge, Card, EmptyState, PageHeader, SeverityBadge, Table, Td, Th } from "@/components/ui";
import { JiraRef, KevBadge, SlaBadge, VulnTabs } from "@/components/vuln-bits";
import { titleCase } from "@/lib/format";
import { getVulnTabCounts, listRemediations } from "@/server/data/vulns";

export const metadata = { title: "Remediation" };

export default async function RemediationPage() {
  const [{ rows, now }, counts] = await Promise.all([listRemediations(), getVulnTabCounts()]);
  return (
    <>
      <PageHeader
        title="Remediation"
        description="Every fix that has been asked for, who owns it and where its Jira issue stands. Jira status syncs every 15 minutes."
      />
      <VulnTabs current="remediation" counts={counts} />
      <Card flush>
        {rows.length === 0 ? (
          <EmptyState title="No remediation items yet">
            Open a vulnerability and choose “Create remediation” to assign it and raise a Jira issue.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Item</Th>
                <Th>Severity</Th>
                <Th align="right">Open assets</Th>
                <Th>Owner</Th>
                <Th>Status</Th>
                <Th>Due</Th>
                <Th>Jira</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const live = r.status === "open" || r.status === "in_progress";
                return (
                  <tr key={r.id} className="hover:bg-wash">
                    <Td className="max-w-md">
                      <Link href={`/vulnerabilities/${r.vulnerabilityId}#remediation`} className="font-medium hover:underline">
                        {r.title}
                      </Link>
                      <span className="mt-0.5 flex items-center gap-1.5 text-xs text-ink-2">
                        {r.ref}
                        {r.kev === 1 && <KevBadge />}
                      </span>
                    </Td>
                    <Td>
                      <SeverityBadge severity={r.severity} />
                    </Td>
                    <Td align="right">{r.openCount}</Td>
                    <Td className="whitespace-nowrap">{r.owner}</Td>
                    <Td>
                      <Badge tone={r.status === "done" ? "good" : live ? "accent" : "neutral"}>{titleCase(r.status)}</Badge>
                      {r.status === "done" && r.openCount > 0 && (
                        <span className="mt-1 block text-xs text-ink-2">Tenable still sees {r.openCount} open</span>
                      )}
                    </Td>
                    <Td>{live ? <SlaBadge dueAt={r.dueAt} now={now} /> : <span className="text-muted">–</span>}</Td>
                    <Td>
                      <JiraRef jiraKey={r.jiraKey} url={r.jiraUrl} status={r.jiraStatus} />
                    </Td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
