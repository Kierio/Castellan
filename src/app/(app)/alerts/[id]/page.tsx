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
} from "@/components/ui";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { formatDateTime, titleCase } from "@/lib/format";
import { attachAlert, promoteAlert, triageAlert } from "@/server/actions/alerts";
import { requireUser } from "@/server/auth/guard";
import { getAlert } from "@/server/data/alerts";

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

export default async function AlertPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await requireUser();
  const data = await getAlert(Number(id));
  if (!data) notFound();
  const { alert, detail, incident, asset, openIncidents, playbooks } = data;
  const canEdit = user.role === "Admin";
  const source = SOURCE_LABEL[alert.source] ?? alert.source;
  const related = Array.isArray(detail?.alerts) ? (detail.alerts as RelatedAlert[]) : [];
  const description = typeof detail?.description === "string" ? detail.description : null;
  // Only https links to the source portal are rendered as links.
  const portalUrl = alert.url && /^https:\/\//i.test(alert.url) ? alert.url : null;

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

          {related.length > 0 && (
            <Card title="Alerts in this incident" description={`${String(detail?.alertCount ?? related.length)} in total`} flush>
              <ul>
                {related.map((r, i) => (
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
                Last triaged {formatDateTime(alert.triagedAt)} by {alert.triagedBy}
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
        </div>
      </div>
    </>
  );
}
