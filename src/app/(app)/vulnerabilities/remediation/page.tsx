import Link from "next/link";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { Badge, Card, EmptyState, PageHeader, SeverityBadge, Table, Td, Th } from "@/components/ui";
import { JiraRef, KevBadge, RemediationStatus, SlaBadge, VulnTabs } from "@/components/vuln-bits";
import { DAY_MS, formatDate } from "@/lib/format";
import { runAutomationNow } from "@/server/actions/vulns";
import { requireUser } from "@/server/auth/guard";
import { getVulnTabCounts, listRemediations } from "@/server/data/vulns";

export const metadata = { title: "Remediation" };

export default async function RemediationPage() {
  const user = await requireUser();
  const [{ rows, now }, counts] = await Promise.all([listRemediations(), getVulnTabCounts()]);
  const unconfirmed = rows.filter((r) => r.status === "awaiting_scan" && r.devices > 0);

  return (
    <>
      <PageHeader
        title="Remediation"
        description="Every fix that has been asked for, who owns it and where it stands. An item closes only when the scanner stops reporting the problem, whatever Jira says."
        actions={
          user.role === "Admin" ? (
            <ActionForm action={runAutomationNow}>
              <SubmitButton variant="secondary">Check now</SubmitButton>
            </ActionForm>
          ) : undefined
        }
      />
      <VulnTabs current="remediation" counts={counts} />

      {unconfirmed.length > 0 && (
        <p className="mb-3 rounded-md bg-warning-wash px-3 py-2 text-sm">
          {unconfirmed.length} item{unconfirmed.length === 1 ? " is" : "s are"} reported as fixed but the scanner still
          sees the problem. They stay open until a scan comes back clean.
        </p>
      )}

      <Card flush>
        {rows.length === 0 ? (
          <EmptyState title="No remediation items yet">
            Raise one from a vulnerability or from the “By fix” tab, or switch on automatic raising in Settings.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Item</Th>
                <Th>Worst severity</Th>
                <Th align="right">Devices left</Th>
                <Th>Owner</Th>
                <Th>Status</Th>
                <Th>Due</Th>
                <Th>Jira</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => {
                const live = r.status === "open" || r.status === "in_progress";
                const daysSinceJiraDone = r.jiraDoneAt ? Math.floor((now - r.jiraDoneAt) / DAY_MS) : null;
                return (
                  <tr key={r.id} className="hover:bg-wash">
                    <Td className="max-w-md">
                      <Link href={`/vulnerabilities/remediation/${r.id}`} className="font-medium hover:underline">
                        {r.title}
                      </Link>
                      <span className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-ink-2">
                        {r.ref}
                        {r.kev === 1 && <KevBadge />}
                        {r.vulnCount > 1 && <span>{r.vulnCount} vulnerabilities</span>}
                        {r.vulnCount === 0 && <Badge tone="warning">Not linked to scan results</Badge>}
                        {r.auto === 1 && <span title="Raised by the automation rules">Automatic</span>}
                      </span>
                    </Td>
                    <Td>{r.severity != null ? <SeverityBadge severity={r.severity} /> : <span className="text-muted">–</span>}</Td>
                    <Td align="right">{r.status === "cancelled" ? "–" : r.devices}</Td>
                    <Td className="whitespace-nowrap">{r.owner}</Td>
                    <Td>
                      <RemediationStatus status={r.status} />
                      {r.status === "awaiting_scan" && r.devices > 0 && (
                        <span className="mt-1 block text-xs text-ink-2">
                          {daysSinceJiraDone != null
                            ? `Closed in Jira ${daysSinceJiraDone === 0 ? "today" : `${daysSinceJiraDone} day${daysSinceJiraDone === 1 ? "" : "s"} ago`}; `
                            : ""}
                          still on {r.devices} device{r.devices === 1 ? "" : "s"}
                        </span>
                      )}
                      {r.status === "done" && r.verifiedAt && (
                        <span className="mt-1 block text-xs text-ink-2">Scan clean on {formatDate(r.verifiedAt)}</span>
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
