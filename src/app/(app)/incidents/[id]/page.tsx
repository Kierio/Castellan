import Link from "next/link";
import { Check } from "lucide-react";
import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { PrintButton } from "@/components/print-button";
import {
  Badge,
  Card,
  DefinitionList,
  Field,
  PageHeader,
  SeverityBadge,
  inputClass,
  linkClass,
  textareaClass,
  type Tone,
} from "@/components/ui";
import { cn } from "@/lib/cn";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { formatDateTime, titleCase } from "@/lib/format";
import { addIncidentEvent, toggleIncidentStep, updateIncident } from "@/server/actions/incidents";
import { requireUser } from "@/server/auth/guard";
import { getIncident } from "@/server/data/incidents";

export const metadata = { title: "Incident" };

const STATUS_TONE: Record<string, Tone> = { open: "critical", contained: "warning", resolved: "good", closed: "neutral" };
const KIND_TONE: Record<string, Tone> = { note: "neutral", action: "accent", status: "warning", evidence: "good" };

function TextBlock({ label, text }: { label: string; text: string | null }) {
  return (
    <div>
      <h3 className="text-xs font-medium text-ink-2">{label}</h3>
      <p className="mt-1 whitespace-pre-wrap text-sm">{text || "Not recorded yet."}</p>
    </div>
  );
}

export default async function IncidentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await requireUser();
  const data = await getIncident(Number(id));
  if (!data) notFound();
  const { incident, events, playbook, alerts } = data;
  const canEdit = user.role === "Admin";
  const steps = playbook?.steps ?? [];
  const doneCount = steps.filter((_, i) => incident.playbookProgress[String(i)]).length;

  return (
    <>
      <PageHeader
        title={`${incident.ref} · ${incident.title}`}
        back={{ href: "/incidents", label: "Incidents" }}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={incident.severity} />
            <Badge tone={STATUS_TONE[incident.status]}>{titleCase(incident.status)}</Badge>
            {incident.isSample && <Badge>Sample record</Badge>}
          </span>
        }
        actions={<PrintButton label="Print report" />}
      />

      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <Card title="Incident record">
            <DefinitionList
              items={[
                ["Lead", incident.lead],
                ["Opened", formatDateTime(incident.openedAt)],
                ["Closed", formatDateTime(incident.closedAt)],
                ["Playbook", playbook?.name ?? titleCase(incident.type)],
              ]}
            />
            <div className="mt-4 space-y-4">
              <TextBlock label="Summary" text={incident.summary} />
              <TextBlock label="Root cause" text={incident.rootCause} />
              <TextBlock label="Lessons and follow-up" text={incident.lessons} />
            </div>

            {canEdit && (
              <details className="no-print mt-4 border-t border-line pt-4">
                <summary className="cursor-pointer text-sm font-medium text-accent-ink hover:underline">
                  Edit record and status
                </summary>
                <ActionForm action={updateIncident} className="mt-4 space-y-3">
                  <input type="hidden" name="id" value={incident.id} />
                  <Field label="Title">
                    <input name="title" required maxLength={200} defaultValue={incident.title} className={inputClass} />
                  </Field>
                  <div className="grid gap-3 sm:grid-cols-3">
                    <Field label="Status">
                      <select name="status" defaultValue={incident.status} className={inputClass}>
                        <option value="open">Open</option>
                        <option value="contained">Contained</option>
                        <option value="resolved">Resolved</option>
                        <option value="closed">Closed</option>
                      </select>
                    </Field>
                    <Field label="Severity">
                      <select name="severity" defaultValue={incident.severity} className={inputClass}>
                        <option value={4}>Critical</option>
                        <option value={3}>High</option>
                        <option value={2}>Medium</option>
                        <option value={1}>Low</option>
                      </select>
                    </Field>
                    <Field label="Lead">
                      <input name="lead" required maxLength={120} defaultValue={incident.lead} className={inputClass} />
                    </Field>
                  </div>
                  <Field label="Summary">
                    <textarea name="summary" rows={4} defaultValue={incident.summary ?? ""} className={textareaClass} />
                  </Field>
                  <Field label="Root cause">
                    <textarea name="rootCause" rows={3} defaultValue={incident.rootCause ?? ""} className={textareaClass} />
                  </Field>
                  <Field label="Lessons and follow-up">
                    <textarea name="lessons" rows={3} defaultValue={incident.lessons ?? ""} className={textareaClass} />
                  </Field>
                  <SubmitButton>Save</SubmitButton>
                </ActionForm>
              </details>
            )}
          </Card>

          <Card title="Timeline" description="Newest first. Record decisions and actions as you go.">
            {canEdit && (
              <ActionForm action={addIncidentEvent} className="no-print mb-4 space-y-2">
                <input type="hidden" name="id" value={incident.id} />
                <textarea name="note" required rows={2} maxLength={4000} className={textareaClass}
                  placeholder="What happened or what you did" aria-label="Timeline entry" />
                <div className="flex items-center gap-2">
                  <select name="kind" defaultValue="note" className={`${inputClass} w-36`} aria-label="Entry type">
                    <option value="note">Note</option>
                    <option value="action">Action taken</option>
                    <option value="evidence">Evidence</option>
                  </select>
                  <SubmitButton variant="secondary">Add entry</SubmitButton>
                </div>
              </ActionForm>
            )}
            <ol className="space-y-3">
              {events.map((e) => (
                <li key={e.id} className="flex gap-3 text-sm">
                  <span className="w-36 shrink-0 text-xs text-ink-2">{formatDateTime(e.at)}</span>
                  <span className="min-w-0 flex-1">
                    <span className="whitespace-pre-wrap">{e.note}</span>
                    <span className="mt-0.5 flex items-center gap-2 text-xs text-ink-2">
                      <Badge tone={KIND_TONE[e.kind]}>{titleCase(e.kind)}</Badge> {e.author}
                    </span>
                  </span>
                </li>
              ))}
            </ol>
          </Card>
        </div>

        <div className="space-y-4">
          {playbook && (
            <Card title={`Playbook: ${playbook.name}`} description={`${doneCount} of ${steps.length} steps done`} flush>
              <ol>
                {steps.map((step, i) => {
                  const done = incident.playbookProgress[String(i)];
                  const newPhase = i === 0 || steps[i - 1].phase !== step.phase;
                  return (
                    <li key={i}>
                      {newPhase && (
                        <p className="border-b border-line bg-wash px-4 py-1.5 text-[11px] font-medium uppercase tracking-wider text-ink-2">
                          {step.phase}
                        </p>
                      )}
                      <div className="flex items-start gap-3 border-b border-line px-4 py-2.5">
                        {canEdit ? (
                          <ActionForm action={toggleIncidentStep} quiet className="no-print shrink-0">
                            <input type="hidden" name="id" value={incident.id} />
                            <input type="hidden" name="step" value={i} />
                            <input type="hidden" name="done" value={done ? "0" : "1"} />
                            <button
                              type="submit"
                              aria-label={done ? `Reopen step: ${step.title}` : `Complete step: ${step.title}`}
                              className={cn(
                                "mt-0.5 flex size-5 items-center justify-center rounded border",
                                done ? "border-good bg-good text-white" : "border-axis bg-surface hover:bg-wash",
                              )}
                            >
                              {done && <Check className="size-3.5" aria-hidden />}
                            </button>
                          </ActionForm>
                        ) : (
                          <span className="mt-0.5 text-xs text-ink-2">{done ? "Done" : "To do"}</span>
                        )}
                        <div className="min-w-0 text-sm">
                          <p className={cn("font-medium", done && "text-ink-2 line-through")}>{step.title}</p>
                          <p className="text-xs text-ink-2">{step.detail}</p>
                          {done && (
                            <p className="mt-0.5 text-xs text-muted">
                              {formatDateTime(done.at)} · {done.by}
                            </p>
                          )}
                        </div>
                      </div>
                    </li>
                  );
                })}
              </ol>
            </Card>
          )}

          <Card title="Linked alerts" flush>
            {alerts.length === 0 ? (
              <p className="px-4 py-3 text-sm text-ink-2">None. Link alerts from the alert’s own page.</p>
            ) : (
              <ul>
                {alerts.map((a) => (
                  <li key={a.id} className="border-b border-line px-4 py-2.5 text-sm last:border-b-0">
                    <Link href={`/alerts/${a.id}`} className={linkClass}>
                      {a.title}
                    </Link>
                    <span className="block text-xs text-ink-2">
                      {SOURCE_LABEL[a.source] ?? a.source}
                      {a.entity && ` · ${a.entity}`}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
      </div>
    </>
  );
}
