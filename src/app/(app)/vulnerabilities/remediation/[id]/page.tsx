import Link from "next/link";
import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import {
  Badge,
  Card,
  DefinitionList,
  EmptyState,
  Field,
  PageHeader,
  ReadOnlyNote,
  SeverityBadge,
  Table,
  Td,
  Th,
  inputClass,
  textareaClass,
} from "@/components/ui";
import { JiraRef, KevBadge, RemediationStatus, SlaBadge } from "@/components/vuln-bits";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { dateInputValue, DAY_MS, formatDate, formatDateTime, titleCase } from "@/lib/format";
import { raiseJiraForRemediation, updateRemediation } from "@/server/actions/vulns";
import { requireUser } from "@/server/auth/guard";
import { getRemediation } from "@/server/data/vulns";

export const metadata = { title: "Remediation item" };

export default async function RemediationItemPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await requireUser();
  const data = await getRemediation(Number(id));
  if (!data) notFound();
  const { item, vulnerabilities, devices, jiraLive, scanner, now } = data;
  const canEdit = user.role === "Admin";
  const live = item.status === "open" || item.status === "in_progress" || item.status === "awaiting_scan";
  const scannerName = SOURCE_LABEL[scanner];
  const jiraDoneDays = item.jiraDoneAt ? Math.floor((now - item.jiraDoneAt.getTime()) / DAY_MS) : null;

  return (
    <>
      <PageHeader
        title={item.title}
        back={{ href: "/vulnerabilities/remediation", label: "Remediation" }}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <span>{item.ref}</span>
            <RemediationStatus status={item.status} />
            {vulnerabilities.some((v) => v.kev === 1) && <KevBadge />}
            {live && <SlaBadge dueAt={item.dueAt?.getTime() ?? null} now={now} />}
          </span>
        }
      />

      {item.status === "awaiting_scan" && devices.length > 0 && (
        <p className="mb-4 rounded-md bg-warning-wash px-3 py-2 text-sm">
          The fix is reported as applied
          {jiraDoneDays != null && ` (closed in Jira ${jiraDoneDays === 0 ? "today" : `${jiraDoneDays} day${jiraDoneDays === 1 ? "" : "s"} ago`})`}
          , but {scannerName} still reports it on {devices.length} device{devices.length === 1 ? "" : "s"}. This item
          closes when a scan comes back clean. If the devices below have been scanned since the fix, it has not worked
          on them.
        </p>
      )}
      {vulnerabilities.length === 0 && (
        <p className="mb-4 rounded-md bg-warning-wash px-3 py-2 text-sm">
          This item is not linked to any vulnerability in the current scan results, so the app cannot tell when it is
          fixed. Cancel it when the work is finished.
        </p>
      )}

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <Card
            title="What it covers"
            description={`${vulnerabilities.length} vulnerabilit${vulnerabilities.length === 1 ? "y" : "ies"}${item.fixKey ? ". New ones for the same product join automatically." : ""}`}
            flush
          >
            {vulnerabilities.length === 0 ? (
              <EmptyState title="Nothing linked" />
            ) : (
              <Table>
                <thead>
                  <tr>
                    <Th>Vulnerability</Th>
                    <Th>Severity</Th>
                    <Th align="right">Still open</Th>
                    <Th align="right">Fixed</Th>
                  </tr>
                </thead>
                <tbody>
                  {vulnerabilities.map((v) => (
                    <tr key={v.id}>
                      <Td className="max-w-md">
                        <Link href={`/vulnerabilities/${v.id}`} className="font-medium hover:underline">
                          {v.name}
                        </Link>
                        <span className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-ink-2">
                          {v.kev === 1 && <KevBadge />}
                          {v.cves.slice(0, 3).join(", ")}
                        </span>
                      </Td>
                      <Td>
                        <SeverityBadge severity={v.severity} />
                      </Td>
                      <Td align="right">{v.open}</Td>
                      <Td align="right">{v.fixed}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>

          <Card
            title="Devices still affected"
            description={devices.length ? `${devices.length} to go, according to the latest ${scannerName} results` : undefined}
            flush
          >
            {devices.length === 0 ? (
              <EmptyState title={item.status === "done" ? "The scanner confirms the fix" : "None left"}>
                {item.status === "done"
                  ? `Closed on ${formatDate(item.verifiedAt)} when the last affected device scanned clean.`
                  : "Nothing this item covers is still reported as open."}
              </EmptyState>
            ) : (
              <Table>
                <thead>
                  <tr>
                    <Th>Device</Th>
                    <Th>Criticality</Th>
                    <Th align="right">Open findings</Th>
                  </tr>
                </thead>
                <tbody>
                  {devices.map((d) => (
                    <tr key={d.assetId}>
                      <Td>
                        <Link href={`/assets/${d.assetId}`} className="font-medium hover:underline">
                          {d.hostname}
                        </Link>
                        {d.ip && <span className="block text-xs text-ink-2">{d.ip}</span>}
                      </Td>
                      <Td>
                        {d.criticality === "high" || d.criticality === "critical" ? (
                          <Badge tone="serious">{titleCase(d.criticality)}</Badge>
                        ) : (
                          titleCase(d.criticality)
                        )}
                      </Td>
                      <Td align="right">{d.vulns}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>
        </div>

        <div className="space-y-4">
          <Card title="Details">
            <DefinitionList
              items={[
                ["Owner", item.owner],
                ["Due", formatDate(item.dueAt)],
                ["Jira", <JiraRef key="jira" jiraKey={item.jiraKey} url={item.jiraUrl} status={item.jiraStatus} />],
                ["Raised", `${formatDateTime(item.createdAt)} by ${item.createdBy}`],
                ...(item.verifiedAt ? ([["Scan clean", formatDateTime(item.verifiedAt)]] as [string, React.ReactNode][]) : []),
                ...(item.notes ? ([["Notes", <span key="notes" className="whitespace-pre-line">{item.notes}</span>]] as [string, React.ReactNode][]) : []),
              ]}
            />
            {canEdit && live && !item.jiraKey && (
              <ActionForm action={raiseJiraForRemediation} className="mt-3">
                <input type="hidden" name="id" value={item.id} />
                <SubmitButton variant="secondary" size="sm">
                  Raise Jira issue
                </SubmitButton>
                {!jiraLive && (
                  <p className="mt-1 text-xs text-ink-2">Jira is not connected, so a placeholder key is attached instead.</p>
                )}
              </ActionForm>
            )}
          </Card>

          {canEdit && item.status !== "done" && (
            <Card
              title="Update"
              description="There is no “done” to choose: the item closes when the scanner stops reporting the problem."
            >
              <ActionForm action={updateRemediation} className="space-y-3">
                <input type="hidden" name="id" value={item.id} />
                <Field label="Status">
                  <select name="status" defaultValue={item.status} className={inputClass}>
                    <option value="open">Open</option>
                    <option value="in_progress">In progress</option>
                    <option value="awaiting_scan">Fix applied, waiting for a scan to confirm</option>
                    <option value="cancelled">Cancelled</option>
                  </select>
                </Field>
                <Field label="Owner">
                  <input name="owner" required maxLength={120} defaultValue={item.owner} className={inputClass} />
                </Field>
                <Field label="Due">
                  <input type="date" name="dueAt" defaultValue={dateInputValue(item.dueAt)} className={inputClass} />
                </Field>
                <Field label="Notes">
                  <textarea name="notes" rows={3} maxLength={2000} defaultValue={item.notes ?? ""} className={textareaClass} />
                </Field>
                <SubmitButton>Save</SubmitButton>
              </ActionForm>
            </Card>
          )}
          {!canEdit && <ReadOnlyNote />}
        </div>
      </div>
    </>
  );
}
