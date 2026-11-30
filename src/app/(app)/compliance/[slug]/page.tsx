import Link from "next/link";
import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { ControlStatusBadge, DriftBadge, MeasureBadge, STATUS_TONE } from "@/components/compliance-bits";
import {
  Badge,
  Card,
  EmptyState,
  Field,
  Meter,
  PageHeader,
  TabLinks,
  buttonClass,
  inputClass,
  linkClass,
  textareaClass,
} from "@/components/ui";
import { formatDate } from "@/lib/format";
import { one, type SearchParams } from "@/lib/page-types";
import { updateControl } from "@/server/actions/compliance";
import { requireUser } from "@/server/auth/guard";
import { getFramework } from "@/server/data/compliance";
import type { ControlRow } from "@/server/db/schema";
import { themeLabel } from "@/server/db/seed/themes";
import { CONTROL_STATUS_LABEL, CONTROL_STATUSES, type ControlStatus } from "@/server/domain/compliance";
import type { MeasureReading } from "@/server/domain/measures";

export const metadata = { title: "Framework" };

function ControlItem({
  control,
  canEdit,
  reading,
  drifting,
  evidenceCount,
}: {
  control: ControlRow;
  canEdit: boolean;
  reading: MeasureReading | undefined;
  drifting: boolean;
  evidenceCount: number;
}) {
  const href = `/compliance/${control.frameworkSlug}/${control.id}`;
  return (
    <li className="border-b border-line last:border-b-0">
      <details className="group">
        <summary className="flex cursor-pointer list-none flex-wrap items-start gap-x-3 gap-y-1.5 px-4 py-2.5 hover:bg-wash">
          <span className="tabular w-20 shrink-0 font-mono text-xs text-ink-2">{control.ref}</span>
          <span className="min-w-0 flex-1 basis-48 text-sm">
            {control.title}
            {(control.owner || control.evidence) && (
              <span className="block truncate text-xs text-ink-2">
                {[control.owner, control.evidence].filter(Boolean).join(" · ")}
              </span>
            )}
          </span>
          <span className="flex flex-wrap items-center gap-1.5">
            {drifting && <DriftBadge />}
            {control.measure && reading && <MeasureBadge met={reading.met} />}
            <ControlStatusBadge status={control.status} />
          </span>
        </summary>
        <div className="border-t border-line bg-page px-4 py-4">
          {drifting && reading && (
            <p className="mb-3 rounded-md bg-serious-wash px-2.5 py-1.5 text-xs">
              Recorded as in place, but its live measure is not met: {reading.detail}
            </p>
          )}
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
              <div className="flex flex-wrap items-center gap-3 md:col-span-2">
                <SubmitButton size="sm">Save</SubmitButton>
                <Link href={href} className={buttonClass("secondary", "sm")}>
                  Evidence and links
                </Link>
                {control.reviewedAt && (
                  <span className="text-xs text-muted">
                    Last updated {formatDate(control.reviewedAt)} by {control.updatedBy}
                  </span>
                )}
              </div>
            </ActionForm>
          ) : (
            <>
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
              <p className="mt-3">
                <Link href={href} className={buttonClass("secondary", "sm")}>
                  Evidence and links
                </Link>
              </p>
            </>
          )}
          <p className="mt-3 text-xs text-ink-2">
            {[
              themeLabel(control.theme) && `Topic: ${themeLabel(control.theme)}`,
              `${evidenceCount} evidence ${evidenceCount === 1 ? "entry" : "entries"}`,
            ]
              .filter(Boolean)
              .join(" · ")}
          </p>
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
  const query = await searchParams;
  const show = one(query.show) ?? "all";
  const theme = one(query.theme);
  const user = await requireUser();
  const data = await getFramework(slug);
  if (!data) notFound();
  const { framework, groups, counts, percent, readings, evidenceCounts } = data;
  const drifting = new Set(data.driftingIds);
  const matches = (control: ControlRow) => {
    if (theme && control.theme !== theme) return false;
    const status: ControlStatus = control.status;
    if (show === "all") return true;
    if (show === "gaps") return status === "not_started" || status === "partial";
    if (show === "doubt") return drifting.has(control.id);
    return status === show;
  };
  const anyVisible = groups.some((g) => g.controls.some(matches));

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
          ...(drifting.size > 0 || show === "doubt"
            ? [{ key: "doubt", label: "Status in doubt", href: `/compliance/${slug}?show=doubt`, count: drifting.size }]
            : []),
        ]}
      />

      {theme && (
        <p className="mb-4 text-sm text-ink-2">
          Showing the topic <span className="font-medium text-ink">{themeLabel(theme)}</span>.{" "}
          <Link href={`/compliance/${slug}`} className={linkClass}>
            Show every control
          </Link>
        </p>
      )}

      <div className="space-y-4">
        {!anyVisible && (
          <Card flush>
            <EmptyState title="No controls match">Nothing in this framework fits the view you picked.</EmptyState>
          </Card>
        )}
        {groups.map((group) => {
          const visible = group.controls.filter(matches);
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
                  <ControlItem
                    key={control.id}
                    control={control}
                    canEdit={user.role === "Admin"}
                    reading={control.measure ? readings[control.measure] : undefined}
                    drifting={drifting.has(control.id)}
                    evidenceCount={evidenceCounts[control.id] ?? 0}
                  />
                ))}
              </ul>
            </Card>
          );
        })}
      </div>
    </>
  );
}
