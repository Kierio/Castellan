import Link from "next/link";
import { ActionForm, SubmitButton } from "@/components/action-form";
import {
  Badge,
  Card,
  EmptyState,
  PageHeader,
  ReadOnlyNote,
  SeverityBadge,
  Table,
  Td,
  Th,
  inputClass,
} from "@/components/ui";
import { JiraRef, KevBadge, RemediationStatus, SlaBadge, VulnTabs } from "@/components/vuln-bits";
import { createRemediation } from "@/server/actions/vulns";
import { requireUser } from "@/server/auth/guard";
import { getVulnTabCounts, listFixGroups } from "@/server/data/vulns";

export const metadata = { title: "Fixes" };

export default async function FixesPage() {
  const user = await requireUser();
  const [{ groups, ungrouped, jiraLive, now }, counts] = await Promise.all([listFixGroups(), getVulnTabCounts()]);
  const canEdit = user.role === "Admin";

  return (
    <>
      <PageHeader
        title="By fix"
        description="Open vulnerabilities grouped by the product whose update clears them. Raise one item per fix, so whoever patches gets one ticket for Firefox, not one per advisory."
      />
      <VulnTabs current="fixes" counts={counts} />

      <Card flush>
        {groups.length === 0 ? (
          <EmptyState title="Nothing to group yet">
            Fixes appear here once the scanner has reported vulnerabilities in a named product.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Fix</Th>
                <Th>Worst severity</Th>
                <Th align="right">Vulnerabilities</Th>
                <Th align="right">Devices</Th>
                <Th>SLA</Th>
                <Th>Remediation</Th>
              </tr>
            </thead>
            <tbody>
              {groups.map((g) => (
                <tr key={g.fixKey} className="align-top hover:bg-wash">
                  <Td className="max-w-sm">
                    <Link
                      href={`/vulnerabilities?fix=${encodeURIComponent(g.fixKey)}`}
                      className="font-medium hover:underline"
                    >
                      Update {g.product}
                    </Link>
                    <span className="mt-1 flex flex-wrap items-center gap-1.5 text-xs text-ink-2">
                      {g.kev === 1 && <KevBadge />}
                      {g.examples[0]}
                      {g.vulns > 1 && ` and ${g.vulns - 1} more`}
                    </span>
                  </Td>
                  <Td>
                    <SeverityBadge severity={g.severity} />
                  </Td>
                  <Td align="right">{g.vulns}</Td>
                  <Td align="right">{g.devices}</Td>
                  <Td>
                    {g.breached > 0 ? (
                      <Badge tone="critical">{g.breached} past SLA</Badge>
                    ) : (
                      <SlaBadge dueAt={g.nextDue} now={now} />
                    )}
                  </Td>
                  <Td className="min-w-64">
                    {g.item && (
                      <span className="block text-sm">
                        <Link href={`/vulnerabilities/remediation/${g.item.id}`} className="hover:underline">
                          {g.item.ref}
                        </Link>{" "}
                        <RemediationStatus status={g.item.status} />
                        <span className="mt-0.5 block text-xs text-ink-2">
                          {g.item.owner} · <JiraRef jiraKey={g.item.jiraKey} url={g.item.jiraUrl} status={g.item.jiraStatus} />
                        </span>
                      </span>
                    )}
                    {!g.item && g.unassigned === 0 && (
                      <span className="text-xs text-ink-2">Covered by items raised per vulnerability</span>
                    )}
                    {g.unassigned > 0 && !g.item && canEdit && (
                      <ActionForm action={createRemediation} className="flex flex-wrap items-center gap-2">
                        <input type="hidden" name="fixKey" value={g.fixKey} />
                        <input
                          name="owner"
                          maxLength={120}
                          defaultValue={g.suggestedOwner ?? ""}
                          aria-label={`Owner for ${g.product}`}
                          placeholder="Owner"
                          className={`${inputClass} w-0 min-w-28 flex-1`}
                        />
                        <label className="flex items-center gap-1.5 text-xs" title={jiraLive ? undefined : "Jira is not connected: a placeholder key is attached"}>
                          <input type="checkbox" name="jira" defaultChecked /> Jira
                        </label>
                        <SubmitButton variant="secondary" size="sm">
                          Raise
                        </SubmitButton>
                      </ActionForm>
                    )}
                    {g.unassigned > 0 && !g.item && !canEdit && <span className="text-muted">None</span>}
                    {g.unassigned > 0 && g.item && (
                      <span className="mt-1 block text-xs text-ink-2">
                        {g.unassigned} newly found; they join this item at the next sync
                      </span>
                    )}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>

      <p className="mt-3 text-sm text-ink-2">
        {ungrouped > 0 && (
          <>
            {ungrouped} open vulnerabilit{ungrouped === 1 ? "y is" : "ies are"} not tied to a product (settings, end-of-life
            systems, certificates). Raise those one at a time from the{" "}
            <Link href="/vulnerabilities?unassigned=1" className="text-accent-ink hover:underline">
              vulnerability list
            </Link>
            .{" "}
          </>
        )}
        Grouping follows the product named by the scanner, so check what an item covers before sending it on.
      </p>
      {!canEdit && (
        <div className="mt-2">
          <ReadOnlyNote />
        </div>
      )}
    </>
  );
}
