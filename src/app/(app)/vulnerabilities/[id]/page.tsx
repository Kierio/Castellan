import Link from "next/link";
import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import {
  Badge,
  Card,
  DefinitionList,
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
import { SCANNER_ID_LABEL, SCANNER_SCORE_LABEL, SOURCE_LABEL } from "@/lib/connectors-meta";
import { dateInputValue, DAY_MS, formatDate, titleCase } from "@/lib/format";
import { createException, createRemediation, revokeException } from "@/server/actions/vulns";
import { requireUser } from "@/server/auth/guard";
import { getVulnerability } from "@/server/data/vulns";

export const metadata = { title: "Vulnerability" };

export default async function VulnerabilityPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await requireUser();
  const data = await getVulnerability(Number(id));
  if (!data) notFound();
  const { vuln, findings, open, remediations, exceptions, kev, siblings, suggestedOwner, earliestDue, jiraLive, now } = data;
  const canEdit = user.role === "Admin";
  const active = remediations.find((r) => ["open", "in_progress", "awaiting_scan"].includes(r.status));
  const fixed = findings.filter((f) => f.state === "fixed");
  const breached = open.filter((f) => !f.excepted && f.due != null && f.due < now).length;

  return (
    <>
      <PageHeader
        title={vuln.name}
        back={{ href: "/vulnerabilities", label: "Vulnerabilities" }}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={vuln.severity} />
            {vuln.kev && <KevBadge ransomware={vuln.kevRansomware} />}
            {!vuln.kev && vuln.exploitAvailable && <Badge tone="serious">Exploit available</Badge>}
            <span>
              {open.length} affected asset{open.length === 1 ? "" : "s"}
              {breached > 0 && ` · ${breached} past SLA`}
            </span>
          </span>
        }
      />

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <Card title="What it is and how to fix it">
            {vuln.synopsis && <p className="text-sm">{vuln.synopsis}</p>}
            {vuln.solution && (
              <div className="mt-3 rounded-md bg-wash p-3">
                <p className="text-xs font-medium text-ink-2">Fix</p>
                <p className="mt-0.5 text-sm">{vuln.solution}</p>
              </div>
            )}
            {kev.length > 0 && (
              <div className="mt-3 rounded-md bg-critical-wash p-3 text-sm">
                <p className="font-medium">On the CISA Known Exploited Vulnerabilities list</p>
                <ul className="mt-1 space-y-0.5 text-xs">
                  {kev.map((k) => (
                    <li key={k.cve}>
                      {k.cve}: {k.name}. Added {k.dateAdded ?? "–"}; CISA due date {k.dueDate ?? "–"}
                      {k.ransomware && "; used in ransomware campaigns"}.
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </Card>

          <Card title="Affected assets" description={`${open.length} open${fixed.length ? ` · ${fixed.length} fixed recently` : ""}`} flush>
            <Table>
              <thead>
                <tr>
                  <Th>Asset</Th>
                  <Th>Port</Th>
                  <Th>First seen</Th>
                  <Th>State</Th>
                  <Th>SLA</Th>
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr key={f.id}>
                    <Td>
                      <Link href={`/assets/${f.assetId}`} className="font-medium hover:underline">
                        {f.hostname}
                      </Link>
                      <span className="block text-xs text-ink-2">
                        {[f.ip, f.os].filter(Boolean).join(" · ")}
                        {(f.criticality === "high" || f.criticality === "critical") &&
                          ` · ${titleCase(f.criticality)} criticality`}
                      </span>
                    </Td>
                    <Td className="whitespace-nowrap">{f.port ? `${f.port}/${f.protocol}` : "–"}</Td>
                    <Td className="whitespace-nowrap">{formatDate(f.firstSeen)}</Td>
                    <Td>
                      {f.state === "fixed" ? (
                        <Badge tone="good">Fixed {formatDate(f.fixedAt)}</Badge>
                      ) : f.state === "reopened" ? (
                        <Badge tone="serious">Reopened</Badge>
                      ) : (
                        <Badge>Open</Badge>
                      )}
                    </Td>
                    <Td>
                      {f.state === "fixed" ? (
                        <span className="text-muted">–</span>
                      ) : (
                        <SlaBadge dueAt={f.due} now={now} excepted={f.excepted === 1} />
                      )}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Card>
        </div>

        <div className="space-y-4">
          <Card title="Details">
            <DefinitionList
              items={[
                ["CVSS", vuln.cvss != null ? vuln.cvss.toFixed(1) : "–"],
                [
                  `${SOURCE_LABEL[vuln.source]} ${SCANNER_SCORE_LABEL[vuln.source]}`,
                  vuln.vendorScore != null
                    ? vuln.source === "tenable"
                      ? vuln.vendorScore.toFixed(1)
                      : `${Math.round(vuln.vendorScore)} of 100`
                    : "–",
                ],
                ["CVEs", vuln.cves.length ? vuln.cves.join(", ") : "None listed"],
                [SCANNER_ID_LABEL[vuln.source], `${vuln.externalId}${vuln.family ? ` · ${vuln.family}` : ""}`],
                ...(vuln.product
                  ? ([
                      [
                        "Fixed by",
                        <Link
                          key="fix"
                          href={`/vulnerabilities?fix=${encodeURIComponent(vuln.product.toLowerCase())}`}
                          className="text-accent-ink hover:underline"
                        >
                          Updating {vuln.product}
                        </Link>,
                      ],
                    ] as [string, React.ReactNode][])
                  : []),
                ["Next due", earliestDue ? formatDate(earliestDue) : "–"],
              ]}
            />
          </Card>

          <div id="remediation" className="scroll-mt-4">
            <Card
              title="Remediation"
              description="One item covers every affected asset, and can cover every vulnerability the same update fixes."
            >
              {remediations.length > 0 && (
                <ul className="mb-4 space-y-3">
                  {remediations.map((r) => (
                    <li key={r.id} className="rounded-md border border-line p-3 text-sm">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <Link href={`/vulnerabilities/remediation/${r.id}`} className="font-medium hover:underline">
                          {r.ref}
                        </Link>
                        <RemediationStatus status={r.status} />
                      </div>
                      {r.title !== vuln.name && <p className="mt-1">{r.title}</p>}
                      <p className="mt-1 text-xs text-ink-2">
                        {r.owner} · due {formatDate(r.dueAt)} ·{" "}
                        <JiraRef jiraKey={r.jiraKey} url={r.jiraUrl} status={r.jiraStatus} />
                      </p>
                    </li>
                  ))}
                </ul>
              )}

              {canEdit && !active && open.length > 0 && (
                <ActionForm action={createRemediation} className="space-y-3">
                  <input type="hidden" name="vulnerabilityId" value={vuln.id} />
                  {vuln.product && (
                    <fieldset className="space-y-1.5 text-sm">
                      <legend className="mb-1 text-xs font-medium text-ink-2">What should it cover?</legend>
                      <label className="flex items-start gap-2">
                        <input type="radio" name="scope" value="product" defaultChecked className="mt-1" />
                        <span>
                          Everything fixed by updating {vuln.product}
                          <span className="block text-xs text-ink-2">
                            {siblings > 0
                              ? `This and ${siblings} other open vulnerabilit${siblings === 1 ? "y" : "ies"}; new ones join automatically.`
                              : "Only this one today; new ones for the product join automatically."}
                          </span>
                        </span>
                      </label>
                      <label className="flex items-center gap-2">
                        <input type="radio" name="scope" value="one" /> Only this vulnerability
                      </label>
                    </fieldset>
                  )}
                  <Field
                    label="Owner"
                    hint={
                      suggestedOwner.rule
                        ? "Suggested by an owner rule in Settings. Change it if this one is different."
                        : "The person or team who will apply the fix. Add owner rules in Settings to fill this in."
                    }
                  >
                    <input
                      name="owner"
                      required
                      maxLength={120}
                      defaultValue={suggestedOwner.rule ? suggestedOwner.owner : ""}
                      className={inputClass}
                      placeholder="e.g. IT Infrastructure"
                    />
                  </Field>
                  <Field label="Due" hint="Leave as is to use the SLA date.">
                    <input type="date" name="dueAt" defaultValue={dateInputValue(earliestDue)} className={inputClass} />
                  </Field>
                  <Field label="Notes">
                    <textarea name="notes" rows={2} className={textareaClass} />
                  </Field>
                  <label className="flex items-start gap-2 text-sm">
                    <input type="checkbox" name="jira" defaultChecked className="mt-1" />
                    <span>
                      Raise a Jira issue
                      {!jiraLive && (
                        <span className="block text-xs text-ink-2">
                          Jira is not connected, so a placeholder key is attached instead.
                        </span>
                      )}
                    </span>
                  </label>
                  <SubmitButton>Create remediation</SubmitButton>
                </ActionForm>
              )}
              {canEdit && open.length === 0 && !active && (
                <p className="text-sm text-ink-2">No open findings remain, so there is nothing to remediate.</p>
              )}
              {!canEdit && <ReadOnlyNote />}
            </Card>
          </div>

          <Card
            title="Exceptions"
            description="Accept the risk for a fixed time. Excepted findings stop counting against the SLA."
          >
            {exceptions.length > 0 && (
              <ul className="mb-4 space-y-3">
                {exceptions.map((e) => {
                  const live = e.revokedAt == null && e.expiresAt > now;
                  return (
                    <li key={e.id} className="rounded-md border border-line p-3 text-sm">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-medium">{e.assetName ?? "All affected assets"}</span>
                        {e.revokedAt != null ? (
                          <Badge>Revoked</Badge>
                        ) : live ? (
                          <Badge tone={e.expiresAt - now < 14 * DAY_MS ? "warning" : "accent"}>
                            Until {formatDate(e.expiresAt)}
                          </Badge>
                        ) : (
                          <Badge>Expired {formatDate(e.expiresAt)}</Badge>
                        )}
                      </div>
                      <p className="mt-1 text-xs text-ink-2">
                        Approved by {e.approver}. {e.justification}
                        {e.riskId && (
                          <>
                            {" "}
                            <Link href={`/risks/${e.riskId}`} className="text-accent-ink hover:underline">
                              Risk entry
                            </Link>
                          </>
                        )}
                      </p>
                      {canEdit && live && (
                        <ActionForm action={revokeException} className="mt-2">
                          <input type="hidden" name="id" value={e.id} />
                          <SubmitButton variant="ghost" size="sm" confirm="Revoke this exception?">
                            Revoke
                          </SubmitButton>
                        </ActionForm>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
            {canEdit && open.length > 0 && (
              <details>
                <summary className="cursor-pointer text-sm text-accent-ink hover:underline">Record an exception</summary>
                <ActionForm action={createException} className="mt-3 space-y-3">
                  <input type="hidden" name="vulnerabilityId" value={vuln.id} />
                  <Field label="Applies to">
                    <select name="assetId" defaultValue="all" className={inputClass}>
                      <option value="all">All affected assets</option>
                      {open.map((f) => (
                        <option key={f.id} value={f.assetId}>
                          {f.hostname}
                        </option>
                      ))}
                    </select>
                  </Field>
                  <Field label="Why it cannot be fixed now">
                    <textarea name="justification" required rows={3} maxLength={2000} className={textareaClass} />
                  </Field>
                  <div className="grid grid-cols-2 gap-2">
                    <Field label="Approved by">
                      <input name="approver" required maxLength={120} className={inputClass} />
                    </Field>
                    <Field label="Expires">
                      <input
                        type="date"
                        name="expiresAt"
                        required
                        defaultValue={dateInputValue(now + 90 * DAY_MS)}
                        className={inputClass}
                      />
                    </Field>
                  </div>
                  <label className="flex items-center gap-2 text-sm">
                    <input type="checkbox" name="addRisk" defaultChecked /> Add to the risk register as an accepted risk
                  </label>
                  <SubmitButton variant="secondary">Record exception</SubmitButton>
                </ActionForm>
              </details>
            )}
          </Card>
        </div>
      </div>
    </>
  );
}
