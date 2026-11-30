import Link from "next/link";
import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { ControlStatusBadge, DriftBadge, MeasureBadge } from "@/components/compliance-bits";
import {
  Badge,
  Card,
  DefinitionList,
  EmptyState,
  Field,
  ReadOnlyNote,
  PageHeader,
  Table,
  Td,
  Th,
  inputClass,
  linkClass,
  textareaClass,
  type Tone,
} from "@/components/ui";
import { formatDate, formatDateTime } from "@/lib/format";
import {
  addControlEvidence,
  applyToRelated,
  deleteControlEvidence,
  updateControl,
} from "@/server/actions/compliance";
import { requireUser } from "@/server/auth/guard";
import { getControl } from "@/server/data/compliance";
import type { ControlEvidenceRow } from "@/server/db/schema";
import { CONTROL_STATUS_LABEL, CONTROL_STATUSES } from "@/server/domain/compliance";
import { CADENCE_LABEL } from "@/server/domain/tasks";

export const metadata = { title: "Control" };

const EVIDENCE_KIND: Record<ControlEvidenceRow["kind"], { label: string; tone: Tone }> = {
  measure: { label: "Live measure", tone: "accent" },
  task: { label: "Recurring task", tone: "good" },
  note: { label: "Note", tone: "neutral" },
};

export default async function ControlPage({
  params,
}: {
  params: Promise<{ slug: string; controlId: string }>;
}) {
  const { slug, controlId } = await params;
  const user = await requireUser();
  const data = await getControl(slug, Number(controlId));
  if (!data) notFound();
  const { framework, control, theme, measure, reading, drifting, task, evidence, evidenceTotal, related, options } = data;
  const canEdit = user.role === "Admin";

  const relatedTable = (
    <Table>
      <thead>
        <tr>
          {canEdit && <Th>Copy</Th>}
          <Th>Framework</Th>
          <Th>Control</Th>
          <Th>Owner</Th>
          <Th>Status</Th>
        </tr>
      </thead>
      <tbody>
        {related.map((r) => (
          <tr key={r.id}>
            {canEdit && (
              <Td>
                <input
                  type="checkbox"
                  name="targets"
                  value={r.id}
                  defaultChecked={r.status === "not_started"}
                  aria-label={`Copy to ${r.frameworkName} ${r.ref}`}
                  className="size-4"
                />
              </Td>
            )}
            <Td className="whitespace-nowrap text-ink-2">{r.frameworkName}</Td>
            <Td>
              <Link href={`/compliance/${r.frameworkSlug}/${r.id}`} className={linkClass}>
                <span className="font-mono text-xs">{r.ref}</span> {r.title}
              </Link>
            </Td>
            <Td className="text-ink-2">{r.owner ?? "–"}</Td>
            <Td>
              <ControlStatusBadge status={r.status} />
            </Td>
          </tr>
        ))}
      </tbody>
    </Table>
  );

  return (
    <>
      <PageHeader
        title={`${control.ref} · ${control.title}`}
        description={`${framework.name}, ${control.grp}.`}
        back={{ href: `/compliance/${slug}`, label: framework.name }}
        actions={
          <>
            {drifting && <DriftBadge />}
            <ControlStatusBadge status={control.status} />
          </>
        }
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Card title="Status and links">
            {canEdit ? (
              <ActionForm action={updateControl} className="grid gap-3 md:grid-cols-2">
                <input type="hidden" name="id" value={control.id} />
                <Field label="Status">
                  <select name="status" defaultValue={control.status} className={inputClass}>
                    {CONTROL_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {CONTROL_STATUS_LABEL[s]}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Owner">
                  <input name="owner" maxLength={120} defaultValue={control.owner ?? ""} className={inputClass} />
                </Field>
                <Field label="Evidence" hint="Where an assessor can see it: a link, a policy name, a report.">
                  <textarea name="evidence" rows={3} defaultValue={control.evidence ?? ""} className={textareaClass} />
                </Field>
                <Field label="Notes">
                  <textarea name="notes" rows={3} defaultValue={control.notes ?? ""} className={textareaClass} />
                </Field>
                <Field label="Topic" hint="Links this control to its equivalents in the other frameworks.">
                  <select name="theme" defaultValue={control.theme ?? ""} className={inputClass}>
                    <option value="">No topic</option>
                    {options.themes.map((t) => (
                      <option key={t.key} value={t.key}>
                        {t.label}
                      </option>
                    ))}
                  </select>
                </Field>
                <Field label="Live measure" hint="A figure the app already holds that shows whether this is working.">
                  <select name="measure" defaultValue={control.measure ?? ""} className={inputClass}>
                    <option value="">None</option>
                    {options.measures.map((m) => (
                      <option key={m.key} value={m.key}>
                        {m.label} (target: {m.targetLabel.toLowerCase()})
                      </option>
                    ))}
                  </select>
                </Field>
                <Field
                  label="Recurring task"
                  hint="Each time this task is completed, an entry is added to the evidence log."
                  className="md:col-span-2"
                >
                  <select name="taskTemplateId" defaultValue={control.taskTemplateId ?? ""} className={inputClass}>
                    <option value="">None</option>
                    {options.tasks.map((t) => (
                      <option key={t.id} value={t.id}>
                        {CADENCE_LABEL[t.cadence]}: {t.title}
                        {t.active ? "" : " (switched off)"}
                      </option>
                    ))}
                  </select>
                </Field>
                <div className="flex flex-wrap items-center gap-3 md:col-span-2">
                  <SubmitButton>Save</SubmitButton>
                  {control.reviewedAt && (
                    <span className="text-xs text-muted">
                      Last updated {formatDate(control.reviewedAt)} by {control.updatedBy}
                    </span>
                  )}
                </div>
              </ActionForm>
            ) : (
              <>
                <DefinitionList
                  items={[
                    ["Status", CONTROL_STATUS_LABEL[control.status]],
                    ["Owner", control.owner ?? "–"],
                    ["Evidence", <span key="e" className="whitespace-pre-wrap">{control.evidence ?? "–"}</span>],
                    ["Notes", <span key="n" className="whitespace-pre-wrap">{control.notes ?? "–"}</span>],
                    ["Topic", theme?.label ?? "–"],
                    ["Live measure", measure?.label ?? "–"],
                    ["Recurring task", task ? `${CADENCE_LABEL[task.cadence]}: ${task.title}` : "–"],
                    ["Last updated", control.reviewedAt ? `${formatDate(control.reviewedAt)} by ${control.updatedBy}` : "–"],
                  ]}
                />
                <div className="mt-3">
                  <ReadOnlyNote />
                </div>
              </>
            )}
          </Card>

          <Card
            title="Evidence log"
            description={
              evidenceTotal > evidence.length
                ? `Latest ${evidence.length} of ${evidenceTotal} entries.`
                : "Task completions, monthly measure readings and your own notes, newest first."
            }
            flush
          >
            {evidence.length === 0 ? (
              <EmptyState title="Nothing recorded yet">
                Link a recurring task or a live measure above and entries appear here on their own. You can also add a
                note.
              </EmptyState>
            ) : (
              <ul>
                {evidence.map((entry) => (
                  <li key={entry.id} className="flex flex-wrap items-start gap-x-3 gap-y-1 border-b border-line px-4 py-2.5">
                    <div className="min-w-0 flex-1 basis-64">
                      <p className="whitespace-pre-wrap text-sm">{entry.summary}</p>
                      <p className="mt-0.5 text-xs text-ink-2">
                        {formatDateTime(entry.at)} · {entry.createdBy}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <Badge tone={EVIDENCE_KIND[entry.kind].tone}>{EVIDENCE_KIND[entry.kind].label}</Badge>
                      {canEdit && entry.kind === "note" && (
                        <ActionForm action={deleteControlEvidence} quiet>
                          <input type="hidden" name="id" value={entry.id} />
                          <SubmitButton variant="ghost" size="sm" confirm="Remove this note from the evidence log?">
                            Remove
                          </SubmitButton>
                        </ActionForm>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
            {canEdit && (
              <div className="p-4">
                <ActionForm action={addControlEvidence} className="flex flex-wrap items-end gap-3">
                  <input type="hidden" name="controlId" value={control.id} />
                  <Field label="Add a note" className="min-w-0 flex-1 basis-64">
                    <input
                      name="summary"
                      required
                      maxLength={1000}
                      className={inputClass}
                      placeholder="What was checked or changed, and where to see it"
                    />
                  </Field>
                  <SubmitButton variant="secondary">Add</SubmitButton>
                </ActionForm>
              </div>
            )}
          </Card>
        </div>

        <div className="space-y-4">
          <Card title="Live measure">
            {measure && reading ? (
              <>
                <p className="text-xs text-ink-2">{measure.label}</p>
                <p className="mt-1 text-2xl font-semibold leading-tight tracking-tight">{reading.display}</p>
                <p className="mt-2 flex flex-wrap items-center gap-2">
                  <MeasureBadge met={reading.met} prefix="" />
                  <span className="text-xs text-ink-2">Target: {measure.targetLabel.toLowerCase()}</span>
                </p>
                <p className="mt-2 text-sm">{reading.detail}</p>
                <p className="mt-1 text-xs text-ink-2">{measure.description}</p>
                {drifting && (
                  <p className="mt-3 rounded-md bg-serious-wash px-2.5 py-1.5 text-xs">
                    This control is recorded as in place, but the measure is not met. Check which of the two is wrong.
                  </p>
                )}
              </>
            ) : (
              <p className="text-sm text-ink-2">
                No measure is linked. Where the app holds a figure that shows this control working, link it and the
                reading appears here.
              </p>
            )}
          </Card>

          <Card title="Recurring task">
            {task ? (
              <>
                <p className="text-sm">{task.title}</p>
                <p className="mt-1 text-xs text-ink-2">
                  {CADENCE_LABEL[task.cadence]}
                  {task.active ? "" : " · switched off"}. Each completion is added to the evidence log.
                </p>
                <p className="mt-2 text-sm">
                  <Link href="/tasks" className={linkClass}>
                    Open recurring tasks
                  </Link>
                </p>
              </>
            ) : (
              <p className="text-sm text-ink-2">No task is linked.</p>
            )}
          </Card>
        </div>
      </div>

      <Card
        className="mt-4"
        title="Related controls in other frameworks"
        description={
          theme
            ? `Controls sharing the topic "${theme.label}". The mapping is a suggestion to review, not an official crosswalk.`
            : "Give this control a topic to see its equivalents in the other frameworks."
        }
        flush
      >
        {related.length === 0 ? (
          <EmptyState title={theme ? "No other framework has a control on this topic" : "No topic set"} />
        ) : canEdit ? (
          // The message the action returns is a direct child of the form, so it is inset here.
          <ActionForm
            action={applyToRelated}
            className="[&>[role=status]]:mx-4 [&>[role=status]]:mb-4 [&>[role=status]]:w-auto"
          >
            <input type="hidden" name="id" value={control.id} />
            {relatedTable}
            <div className="flex flex-wrap items-center gap-3 p-4">
              <SubmitButton
                variant="secondary"
                confirm={`Copy the status "${CONTROL_STATUS_LABEL[control.status]}", the owner and the evidence text to the ticked controls? What they hold now is replaced.`}
              >
                Copy status, owner and evidence to ticked
              </SubmitButton>
              <span className="text-xs text-ink-2">
                Controls not yet started are ticked for you. Check each one really is the same requirement first.
              </span>
            </div>
          </ActionForm>
        ) : (
          relatedTable
        )}
      </Card>
    </>
  );
}
