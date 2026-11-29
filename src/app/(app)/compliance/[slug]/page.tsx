import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import {
  Badge,
  Card,
  Field,
  Meter,
  PageHeader,
  TabLinks,
  inputClass,
  textareaClass,
  type Tone,
} from "@/components/ui";
import { formatDate } from "@/lib/format";
import { one, type SearchParams } from "@/lib/page-types";
import { updateControl } from "@/server/actions/compliance";
import { requireUser } from "@/server/auth/guard";
import { getFramework } from "@/server/data/compliance";
import type { ControlRow } from "@/server/db/schema";
import { CONTROL_STATUS_LABEL, CONTROL_STATUSES, type ControlStatus } from "@/server/domain/compliance";

export const metadata = { title: "Framework" };

const STATUS_TONE: Record<ControlStatus, Tone> = {
  not_started: "neutral",
  partial: "warning",
  implemented: "good",
  not_applicable: "neutral",
};

function ControlItem({ control, canEdit }: { control: ControlRow; canEdit: boolean }) {
  return (
    <li className="border-b border-line last:border-b-0">
      <details className="group">
        <summary className="flex cursor-pointer list-none items-start gap-3 px-4 py-2.5 hover:bg-wash">
          <span className="tabular w-20 shrink-0 font-mono text-xs text-ink-2">{control.ref}</span>
          <span className="min-w-0 flex-1 text-sm">
            {control.title}
            {(control.owner || control.evidence) && (
              <span className="block truncate text-xs text-ink-2">
                {[control.owner, control.evidence].filter(Boolean).join(" · ")}
              </span>
            )}
          </span>
          <Badge tone={STATUS_TONE[control.status]} dot={control.status !== "not_applicable"}>
            {CONTROL_STATUS_LABEL[control.status]}
          </Badge>
        </summary>
        <div className="border-t border-line bg-page px-4 py-4">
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
                <textarea name="evidence" rows={2} defaultValue={control.evidence ?? ""} className={textareaClass} />
              </Field>
              <Field label="Notes">
                <textarea name="notes" rows={2} defaultValue={control.notes ?? ""} className={textareaClass} />
              </Field>
              <div className="flex items-center gap-3 md:col-span-2">
                <SubmitButton size="sm">Save</SubmitButton>
                {control.reviewedAt && (
                  <span className="text-xs text-muted">
                    Last updated {formatDate(control.reviewedAt)} by {control.updatedBy}
                  </span>
                )}
              </div>
            </ActionForm>
          ) : (
            <dl className="grid gap-2 text-sm md:grid-cols-2">
              <div>
                <dt className="text-xs text-ink-2">Owner</dt>
                <dd>{control.owner ?? "–"}</dd>
              </div>
              <div>
                <dt className="text-xs text-ink-2">Last updated</dt>
                <dd>{formatDate(control.reviewedAt)}</dd>
              </div>
              <div>
                <dt className="text-xs text-ink-2">Evidence</dt>
                <dd className="whitespace-pre-wrap">{control.evidence ?? "–"}</dd>
              </div>
              <div>
                <dt className="text-xs text-ink-2">Notes</dt>
                <dd className="whitespace-pre-wrap">{control.notes ?? "–"}</dd>
              </div>
            </dl>
          )}
        </div>
      </details>
    </li>
  );
}

export default async function FrameworkPage({
  params,
  searchParams,
}: {
  params: Promise<{ slug: string }>;
  searchParams: SearchParams;
}) {
  const { slug } = await params;
  const show = one((await searchParams).show) ?? "all";
  const user = await requireUser();
  const data = await getFramework(slug);
  if (!data) notFound();
  const { framework, groups, counts, percent } = data;
  const matches = (status: ControlStatus) =>
    show === "all" || (show === "gaps" ? status === "not_started" || status === "partial" : status === show);

  return (
    <>
      <PageHeader
        title={framework.name}
        description={`${framework.version}. ${framework.description}`}
        back={{ href: "/compliance", label: "Compliance" }}
      />

      <Card className="mb-4">
        <div className="flex flex-wrap items-center gap-x-8 gap-y-3">
          <div>
            <p className="text-xs text-ink-2">Progress</p>
            <p className="text-2xl font-semibold">{percent == null ? "–" : `${percent}%`}</p>
          </div>
          <div className="min-w-48 flex-1">
            <Meter value={percent ?? 0} label="Progress" tone={percent === 100 ? "good" : "accent"} />
          </div>
          <ul className="flex flex-wrap gap-2">
            {CONTROL_STATUSES.map((s) => (
              <li key={s}>
                <Badge tone={STATUS_TONE[s]} dot={s !== "not_applicable"}>
                  {counts[s]} {CONTROL_STATUS_LABEL[s].toLowerCase()}
                </Badge>
              </li>
            ))}
          </ul>
        </div>
      </Card>

      <TabLinks
        current={show}
        tabs={[
          { key: "all", label: "All controls", href: `/compliance/${slug}`, count: data.total },
          { key: "gaps", label: "Gaps", href: `/compliance/${slug}?show=gaps`, count: counts.not_started + counts.partial },
          { key: "implemented", label: "In place", href: `/compliance/${slug}?show=implemented`, count: counts.implemented },
        ]}
      />

      <div className="space-y-4">
        {groups.map((group) => {
          const visible = group.controls.filter((c) => matches(c.status));
          if (visible.length === 0) return null;
          const done = group.controls.filter((c) => c.status === "implemented").length;
          return (
            <Card
              key={group.name}
              title={group.name}
              description={`${done} of ${group.controls.length} in place`}
              flush
            >
              <ul>
                {visible.map((control) => (
                  <ControlItem key={control.id} control={control} canEdit={user.role === "Admin"} />
                ))}
              </ul>
            </Card>
          );
        })}
      </div>
    </>
  );
}
