import Link from "next/link";
import { ExternalLink } from "lucide-react";
import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import {
  Badge,
  Card,
  DefinitionList,
  Field,
  LinkButton,
  PageHeader,
  ReadOnlyNote,
  SeverityBadge,
  inputClass,
  linkClass,
  textareaClass,
  type Tone,
} from "@/components/ui";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { DAY_MS, dateInputValue, formatDateTime, relativeTime, titleCase } from "@/lib/format";
import { SEVERITY_LABEL, toSeverity } from "@/lib/severity";
import { attachAlert, bulkAttachAlerts, createAlertRule, promoteAlert, triageAlert } from "@/server/actions/alerts";
import { requireUser } from "@/server/auth/guard";
import { getAlert, getAlertContext, type AlertContext, type DeviceContext, type UserContext } from "@/server/data/alerts";
import { RULE_DEFAULT_MAX_SEVERITY, RULE_MAX_DAYS, ruleState } from "@/server/domain/alert-rules";

export const metadata = { title: "Alert" };

type RelatedAlert = { title?: string; severity?: string; category?: string; service?: string };

/** Best first guess at a playbook from the alert's wording. */
function suggestPlaybook(text: string): string {
  const t = text.toLowerCase();
  if (/ransom/.test(t)) return "ransomware";
  if (/(phish|email|url|inbox|mail)/.test(t)) return "phishing";
  if (/(risky user|sign-in|password spray|token|credential|travel|account)/.test(t)) return "compromised-account";
  if (/(dlp|data loss|exfiltrat|shared externally)/.test(t)) return "data-leak";
  return "malware";
}

const CRITICALITY_TONE: Record<string, Tone> = { critical: "critical", high: "serious", normal: "neutral", low: "neutral" };

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

function OtherAlerts({ count, entityKey }: { count: number; entityKey: string }) {
  if (count === 0) return <>None</>;
  return (
    <Link href={`/alerts?triage=all&entity=${encodeURIComponent(entityKey)}`} className={linkClass}>
      {plural(count, "other alert")}
    </Link>
  );
}

function DeviceCard({ context }: { context: DeviceContext }) {
  const { asset } = context;
  if (!asset) {
    return (
      <Card title="About this device">
        <p className="text-sm">
          No tool has a device called <strong className="font-medium">{context.key}</strong> in its inventory. An alert
          about a device nothing else knows is worth a closer look.
        </p>
        <div className="mt-3">
          <DefinitionList items={[["Other alerts, last 30 days", <OtherAlerts key="o" count={context.recentAlerts} entityKey={context.key} />]]} />
        </div>
      </Card>
    );
  }
  return (
    <Card title="About this device" description="What the other tools already know about it.">
      <DefinitionList
        items={[
          [
            "Device",
            <span key="d">
              <Link href={`/assets/${asset.id}`} className={linkClass}>
                {asset.hostname}
              </Link>{" "}
              <span className="text-ink-2">
                · {titleCase(asset.type)}
                {asset.ip ? ` · ${asset.ip}` : ""}
              </span>
            </span>,
          ],
          ["Criticality", <Badge key="c" tone={CRITICALITY_TONE[asset.criticality] ?? "neutral"}>{titleCase(asset.criticality)}</Badge>],
          ["Owner", asset.owner ?? "Not recorded"],
          ["Operating system", asset.os ?? "Unknown"],
          ["Seen by", context.seenBy.length ? context.seenBy.join(", ") : "No tool"],
          [
            "Coverage",
            context.gaps.length ? (
              <span key="g" className="flex flex-wrap gap-1.5">
                {context.gaps.map((gap) => (
                  <Badge key={gap} tone="warning">
                    {gap}
                  </Badge>
                ))}
              </span>
            ) : (
              "No gaps found"
            ),
          ],
          [
            "Open vulnerabilities",
            context.openFindings === 0 ? (
              "None"
            ) : (
              <span key="v">
                {context.openFindings}
                {context.exploited > 0 && (
                  <>
                    {" "}
                    <Badge tone="critical">{context.exploited} known to be exploited</Badge>
                  </>
                )}
              </span>
            ),
          ],
          ["Other alerts, last 30 days", <OtherAlerts key="o" count={context.recentAlerts} entityKey={context.key} />],
        ]}
      />
      {context.worst.length > 0 && (
        <div className="mt-4 border-t border-line pt-3">
          <h3 className="mb-2 text-xs font-medium text-ink-2">Worst open vulnerabilities on this device</h3>
          <ul className="space-y-1.5 text-sm">
            {context.worst.map((v) => (
              <li key={v.id} className="flex flex-wrap items-center justify-between gap-2">
                <Link href={`/vulnerabilities/${v.id}`} className={`min-w-0 ${linkClass}`}>
                  {v.name}
                </Link>
                <span className="flex shrink-0 items-center gap-1.5">
                  {v.kev === 1 && <Badge tone="critical">Exploited</Badge>}
                  <SeverityBadge severity={v.severity} />
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}

function UserCard({ context }: { context: UserContext }) {
  const nothing =
    !context.mfaMissing && context.roles.length === 0 && context.staleDays == null && !context.guest && !context.risky;
  const items: [string, React.ReactNode][] = [["Account", context.upn]];
  if (context.mfaMissing) {
    items.push(["MFA", <Badge key="m" tone="critical">Not registered</Badge>]);
  } else if (context.entraSynced) {
    items.push(["MFA", "No gap recorded"]);
  }
  if (context.roles.length > 0) {
    items.push([
      "Privileged roles",
      <span key="r" className="flex flex-wrap gap-1.5">
        {context.roles.map((role) => (
          <Badge key={role} tone={role === "Global Administrator" ? "serious" : "warning"}>
            {role}
          </Badge>
        ))}
      </span>,
    ]);
  } else if (context.entraSynced) {
    items.push(["Privileged roles", "None"]);
  }
  if (context.staleDays != null) {
    items.push([
      "Sign-in activity",
      <Badge key="s" tone="warning">
        {context.staleDays > 0 ? `No sign-in for ${context.staleDays} days` : "Inactive account"}
      </Badge>,
    ]);
  }
  if (context.guest) items.push(["Account type", <Badge key="g">Guest account</Badge>]);
  if (context.risky) {
    items.push([
      "Entra ID risk",
      <span key="k" className="flex flex-wrap items-center gap-1.5">
        <SeverityBadge severity={context.risky.severity} />
        <Link href={`/alerts/${context.risky.id}`} className={linkClass}>
          {context.risky.title}
        </Link>
      </span>,
    ]);
  }
  items.push(["Other alerts, last 30 days", <OtherAlerts key="o" count={context.recentAlerts} entityKey={context.upn.toLowerCase()} />]);

  return (
    <Card title="About this user" description="What Entra ID and the other alerts say about the account.">
      <DefinitionList items={items} />
      {nothing && (
        <p className="mt-3 text-xs text-ink-2">
          {context.entraSynced
            ? "Nothing else is recorded against this account. If the address is outside your organisation, Entra ID will not know it."
            : "Entra ID has not synced yet, so nothing is known about this account."}
        </p>
      )}
    </Card>
  );
}

function ContextCard({ context }: { context: AlertContext }) {
  if (context.kind === "device") return <DeviceCard context={context} />;
  if (context.kind === "user") return <UserCard context={context} />;
  return (
    <Card title="About the device or user">
      <p className="text-sm text-ink-2">This alert does not name a device or a user, so there is nothing to look up.</p>
    </Card>
  );
}

export default async function AlertPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await requireUser();
  const data = await getAlert(Number(id));
  if (!data) notFound();
  const context = await getAlertContext(data.alert.id);
  const { alert, detail, incident, asset, openIncidents, playbooks, related, relatedWindowDays, rule, now } = data;
  const canEdit = user.role === "Admin";
  const source = SOURCE_LABEL[alert.source] ?? alert.source;
  const inIncident = Array.isArray(detail?.alerts) ? (detail.alerts as RelatedAlert[]) : [];
  const description = typeof detail?.description === "string" ? detail.description : null;
  // Only https links to the source portal are rendered as links.
  const portalUrl = alert.url && /^https:\/\//i.test(alert.url) ? alert.url : null;
  const unlinked = related.filter((r) => r.incidentId == null);
  // Linking the related set also brings this alert along when it has no incident yet.
  const linkIds = [...(alert.incidentId == null ? [alert.id] : []), ...unlinked.map((r) => r.id)];
  const coveredByRule = rule != null && ruleState(rule, new Date(now)) === "active";

  return (
    <>
      <PageHeader
        title={alert.title}
        back={{ href: "/alerts", label: "Alerts" }}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={alert.severity} />
            <span>
              {source} · first seen {formatDateTime(alert.firstSeen)}
            </span>
          </span>
        }
        actions={
          portalUrl && (
            <LinkButton href={portalUrl} external>
              Open in {source} <ExternalLink className="size-3.5" aria-hidden />
            </LinkButton>
          )
        }
      />

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <Card title="Details">
            <DefinitionList
              items={[
                ["Source", source],
                ["Category", alert.category ?? "–"],
                [
                  "Entity",
                  asset ? (
                    <Link href={`/assets/${asset.id}`} className={linkClass}>
                      {alert.entity}
                    </Link>
                  ) : (
                    (alert.entity ?? "–")
                  ),
                ],
                ["Status at source", alert.sourceStatus ? titleCase(alert.sourceStatus) : "–"],
                ["Last updated", formatDateTime(alert.lastUpdated)],
                ...(typeof detail?.assignedTo === "string" ? ([["Assigned at source", detail.assignedTo]] as [string, string][]) : []),
              ]}
            />
            {description && <p className="mt-4 rounded-md bg-wash p-3 text-sm">{description}</p>}
          </Card>

          <ContextCard context={context} />

          {inIncident.length > 0 && (
            <Card title={`Alerts inside this ${source} incident`} description={`${String(detail?.alertCount ?? inIncident.length)} in total`} flush>
              <ul>
                {inIncident.map((r, i) => (
                  <li key={i} className="flex items-start justify-between gap-3 border-b border-line px-4 py-2.5 text-sm last:border-b-0">
                    <span className="min-w-0">
                      {r.title}
                      <span className="block text-xs text-ink-2">
                        {[r.category, r.service].filter(Boolean).join(" · ")}
                      </span>
                    </span>
                    <span className="shrink-0 text-xs text-ink-2">{r.severity ? titleCase(r.severity) : ""}</span>
                  </li>
                ))}
              </ul>
            </Card>
          )}

          {alert.entity && (
            <Card
              title="Related alerts"
              description={`Other alerts about ${alert.entity}, from any tool, within ${relatedWindowDays} days either side of this one.`}
              flush
            >
              {related.length === 0 ? (
                <p className="px-4 py-3 text-sm text-ink-2">No other tool has reported this device or user in that time.</p>
              ) : (
                <>
                  <ul>
                    {related.map((r) => (
                      <li key={r.id} className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-4 py-2.5 text-sm last:border-b-0">
                        <span className="min-w-0">
                          <Link href={`/alerts/${r.id}`} className="font-medium hover:underline">
                            {r.title}
                          </Link>
                          <span className="block text-xs text-ink-2">
                            {SOURCE_LABEL[r.source] ?? r.source} · {relativeTime(r.firstSeen, new Date(now))} ·{" "}
                            {r.incidentRef ? (
                              <Link href={`/incidents/${r.incidentId}`} className="hover:underline">
                                {r.incidentRef}
                              </Link>
                            ) : r.triage === "closed" ? (
                              r.resolution ? titleCase(r.resolution) : "Closed"
                            ) : (
                              titleCase(r.triage)
                            )}
                          </span>
                        </span>
                        <span className="shrink-0">
                          <SeverityBadge severity={r.severity} />
                        </span>
                      </li>
                    ))}
                  </ul>
                  {canEdit && unlinked.length > 0 && openIncidents.length > 0 && (
                    <ActionForm action={bulkAttachAlerts} className="flex flex-wrap items-end gap-2 border-t border-line px-4 py-3">
                      {linkIds.map((linkId) => (
                        <input key={linkId} type="hidden" name="ids" value={linkId} />
                      ))}
                      <Field
                        label={
                          alert.incidentId == null
                            ? `Link this alert and the ${plural(unlinked.length, "unlinked related alert")} to`
                            : `Link the ${plural(unlinked.length, "unlinked related alert")} to`
                        }
                        className="min-w-56 flex-1"
                      >
                        <select name="incidentId" defaultValue={alert.incidentId ?? undefined} className={inputClass}>
                          {openIncidents.map((i) => (
                            <option key={i.id} value={i.id}>
                              {i.ref} · {i.title}
                            </option>
                          ))}
                        </select>
                      </Field>
                      <SubmitButton variant="secondary">Link them</SubmitButton>
                    </ActionForm>
                  )}
                </>
              )}
            </Card>
          )}
        </div>

        <div className="space-y-4">
          <Card title="Triage">
            {canEdit ? (
              <ActionForm action={triageAlert} className="space-y-3">
                <input type="hidden" name="id" value={alert.id} />
                <Field label="Status">
                  <select name="triage" defaultValue={alert.triage} className={inputClass}>
                    <option value="new">New</option>
                    <option value="investigating">Investigating</option>
                    <option value="closed">Closed</option>
                  </select>
                </Field>
                <Field label="Outcome" hint="Required when closing.">
                  <select name="resolution" defaultValue={alert.resolution ?? ""} className={inputClass}>
                    <option value="">Not decided</option>
                    <option value="true_positive">True positive</option>
                    <option value="false_positive">False positive</option>
                    <option value="benign">Benign (expected activity)</option>
                  </select>
                </Field>
                <Field label="Assigned to">
                  <input name="assignee" maxLength={120} defaultValue={alert.assignee ?? ""} className={inputClass} />
                </Field>
                <Field label="Notes">
                  <textarea name="notes" rows={4} defaultValue={alert.notes ?? ""} className={textareaClass}
                    placeholder="What you checked and what you found" />
                </Field>
                <SubmitButton>Save triage</SubmitButton>
              </ActionForm>
            ) : (
              <>
                <DefinitionList
                  items={[
                    ["Status", titleCase(alert.triage)],
                    ["Outcome", alert.resolution ? titleCase(alert.resolution) : "–"],
                    ["Assigned to", alert.assignee ?? "–"],
                    ["Notes", alert.notes ?? "–"],
                  ]}
                />
                <div className="mt-3">
                  <ReadOnlyNote />
                </div>
              </>
            )}
            {alert.triagedAt && (
              <p className="mt-3 text-xs text-muted">
                {alert.triagedBy === "rule"
                  ? `Closed automatically ${formatDateTime(alert.triagedAt)}`
                  : `Last triaged ${formatDateTime(alert.triagedAt)} by ${alert.triagedBy}`}
              </p>
            )}
            {alert.ruleId != null && (
              <p className="mt-2 rounded-md bg-wash px-2.5 py-1.5 text-xs">
                Closed by the rule{" "}
                <Link href="/alerts?view=rules" className={linkClass}>
                  {rule ? `“${rule.name}”` : "that has since been removed"}
                </Link>
                {rule ? `: ${rule.reason}` : "."}
              </p>
            )}
          </Card>

          <Card title="Incident" description="Promote when this needs coordinated response and a record.">
            {incident ? (
              <p className="text-sm">
                Part of{" "}
                <Link href={`/incidents/${incident.id}`} className={linkClass}>
                  {incident.ref}
                </Link>
                : {incident.title} <Badge>{titleCase(incident.status)}</Badge>
              </p>
            ) : canEdit ? (
              <div className="space-y-4">
                <ActionForm action={promoteAlert} className="space-y-3">
                  <input type="hidden" name="id" value={alert.id} />
                  <Field label="Incident title">
                    <input name="title" required maxLength={200} defaultValue={alert.title} className={inputClass} />
                  </Field>
                  <div className="grid grid-cols-2 gap-2">
                    <Field label="Playbook">
                      <select name="type" defaultValue={suggestPlaybook(`${alert.title} ${alert.category ?? ""} ${alert.kind}`)} className={inputClass}>
                        {playbooks.map((p) => (
                          <option key={p.slug} value={p.slug}>
                            {p.name}
                          </option>
                        ))}
                      </select>
                    </Field>
                    <Field label="Severity">
                      <select name="severity" defaultValue={Math.max(1, alert.severity)} className={inputClass}>
                        <option value={4}>Critical</option>
                        <option value={3}>High</option>
                        <option value={2}>Medium</option>
                        <option value={1}>Low</option>
                      </select>
                    </Field>
                  </div>
                  {unlinked.length > 0 && (
                    <label className="flex items-start gap-2 text-sm">
                      <input type="checkbox" name="includeRelated" className="mt-0.5" />
                      <span>
                        Include the {plural(unlinked.length, "related alert")} about {alert.entity}
                      </span>
                    </label>
                  )}
                  <SubmitButton variant="secondary">Open an incident</SubmitButton>
                </ActionForm>
                {openIncidents.length > 0 && (
                  <ActionForm action={attachAlert} className="space-y-2 border-t border-line pt-4">
                    <input type="hidden" name="id" value={alert.id} />
                    <Field label="Or add to an open incident">
                      <select name="incidentId" className={inputClass}>
                        {openIncidents.map((i) => (
                          <option key={i.id} value={i.id}>
                            {i.ref} · {i.title}
                          </option>
                        ))}
                      </select>
                    </Field>
                    <SubmitButton variant="ghost" size="sm">
                      Link alert
                    </SubmitButton>
                  </ActionForm>
                )}
              </div>
            ) : (
              <p className="text-sm text-ink-2">Not part of an incident.</p>
            )}
          </Card>

          {canEdit && (
            <Card title="Suppress alerts like this" description="For known noise only. Matching alerts are closed as benign when they arrive.">
              {coveredByRule ? (
                <p className="text-sm text-ink-2">
                  Already covered by the rule &ldquo;{rule.name}&rdquo;. Manage it under{" "}
                  <Link href="/alerts?view=rules" className={linkClass}>
                    Rules
                  </Link>
                  .
                </p>
              ) : (
                <details>
                  <summary className="cursor-pointer text-sm font-medium">Create a rule from this alert</summary>
                  <ActionForm action={createAlertRule} className="mt-3 space-y-3">
                    <Field label="Name">
                      <input name="name" required maxLength={120} defaultValue={`Suppress: ${alert.title}`.slice(0, 120)} className={inputClass} />
                    </Field>
                    <Field label="Source">
                      <select name="source" defaultValue={alert.source} className={inputClass}>
                        <option value="">Any source</option>
                        <option value="defender">Defender XDR</option>
                        <option value="azure">Defender for Cloud</option>
                        <option value="entra">Entra ID</option>
                        <option value="auvik">Auvik</option>
                      </select>
                    </Field>
                    <Field label="Title contains">
                      <input name="titleContains" required minLength={3} maxLength={200} defaultValue={alert.title.slice(0, 200)} className={inputClass} />
                    </Field>
                    <Field label="Device or user contains (optional)" hint="Clear this to cover every device and user.">
                      <input name="entityContains" maxLength={200} defaultValue={alert.entity ?? ""} className={inputClass} />
                    </Field>
                    <Field
                      label="Covers alerts up to"
                      hint={
                        alert.severity > RULE_DEFAULT_MAX_SEVERITY
                          ? `This alert is ${SEVERITY_LABEL[toSeverity(alert.severity)]}, so the rule will not cover it unless you raise this.`
                          : undefined
                      }
                    >
                      <select name="maxSeverity" defaultValue={RULE_DEFAULT_MAX_SEVERITY} className={inputClass}>
                        <option value={1}>Low</option>
                        <option value={2}>Medium</option>
                        <option value={3}>High</option>
                        <option value={4}>Critical</option>
                      </select>
                    </Field>
                    <Field label="Expires" hint="At most one year ahead.">
                      <input
                        type="date"
                        name="expiresAt"
                        required
                        defaultValue={dateInputValue(now + 90 * DAY_MS)}
                        max={dateInputValue(now + RULE_MAX_DAYS * DAY_MS)}
                        className={inputClass}
                      />
                    </Field>
                    <Field label="Why this is safe to ignore">
                      <textarea name="reason" required maxLength={500} rows={2} className={textareaClass} />
                    </Field>
                    <SubmitButton variant="secondary">Save rule</SubmitButton>
                  </ActionForm>
                </details>
              )}
            </Card>
          )}
        </div>
      </div>
    </>
  );
}
