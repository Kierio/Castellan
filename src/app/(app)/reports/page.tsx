import Link from "next/link";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { PrintButton } from "@/components/print-button";
import {
  Badge,
  Meter,
  PageHeader,
  SeverityBadge,
  Table,
  Td,
  Th,
  buttonClass,
  textareaClass,
  type Tone,
} from "@/components/ui";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { DAY_MS, formatDate, formatDateTime, formatNumber, titleCase } from "@/lib/format";
import { one, type SearchParams } from "@/lib/page-types";
import { refreezeReport, saveReportNotes } from "@/server/actions/settings";
import { requireUser } from "@/server/auth/guard";
import { getMonthlyReport } from "@/server/data/report";
import { RISK_LEVEL_LABEL, riskLevel, type RiskLevel } from "@/server/domain/risk";

export const metadata = { title: "Monthly report" };

type Movement = { start: number | null; end: number | null };

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="mt-8 break-inside-avoid">
      <h2 className="border-b border-line pb-2 text-base font-semibold">{title}</h2>
      <div className="mt-4">{children}</div>
    </section>
  );
}

/** A headline figure with how it moved over the month, stated in words. */
function Figure({
  label,
  value,
  movement,
  unit = "",
  lowerIsBetter = false,
  note,
}: {
  label: string;
  value: React.ReactNode;
  movement?: Movement;
  unit?: string;
  lowerIsBetter?: boolean;
  note?: string;
}) {
  let change: React.ReactNode = note ?? null;
  if (movement && movement.start != null && movement.end != null) {
    const delta = Math.round((movement.end - movement.start) * 10) / 10;
    if (delta === 0) change = "No change over the month";
    else {
      const better = lowerIsBetter ? delta < 0 : delta > 0;
      change = (
        <>
          {delta > 0 ? "Up" : "Down"} {Math.abs(delta)}
          {unit} over the month, {better ? "an improvement" : "a deterioration"}
        </>
      );
    }
  }
  return (
    <div className="rounded-lg border border-line bg-surface p-4">
      <p className="text-xs text-ink-2">{label}</p>
      <p className="mt-1 text-2xl font-semibold leading-tight">{value}</p>
      {change && <p className="mt-1 text-xs text-ink-2">{change}</p>}
    </div>
  );
}

const LEVEL_TONE: Record<RiskLevel, Tone> = { low: "neutral", medium: "warning", high: "serious", critical: "critical" };

export default async function ReportPage({ searchParams }: { searchParams: SearchParams }) {
  const user = await requireUser();
  const r = await getMonthlyReport(one((await searchParams).month));
  const { month, metrics: m, vuln, detection, posture, governance } = r;
  const slaPct = vuln.slaTotal > 0 ? Math.round(((vuln.slaTotal - vuln.slaBreached) / vuln.slaTotal) * 100) : null;
  const taskPct = governance.tasks.total > 0 ? Math.round((governance.tasks.done / governance.tasks.total) * 100) : null;
  const alertTotal = detection.alertsBySource.reduce((sum, a) => sum + a.n, 0);
  const pctText = (v: number | null) => (v == null ? "–" : `${Math.round(v)}%`);

  return (
    <div className="mx-auto max-w-4xl">
      <PageHeader
        title={`Security report: ${month.label}`}
        description={
          r.frozenAt
            ? r.frozenAt.getTime() > month.end.getTime() + 2 * DAY_MS
              ? `Frozen on ${formatDateTime(r.frozenAt)}, some time after the month closed, so figures described as "now" are as of that date.`
              : `Frozen on ${formatDateTime(r.frozenAt)}, as it stood when the month closed.`
            : `Generated ${formatDateTime(r.generatedAt)}${month.isCurrent ? ". The month is still in progress, so figures will move." : " from current data: no copy was frozen when this month closed."}`
        }
        actions={
          <>
            <Link href={`/reports?month=${month.previous}`} className={buttonClass("secondary")}>
              <ChevronLeft className="size-4" aria-hidden /> Previous
            </Link>
            {month.next && (
              <Link href={`/reports?month=${month.next}`} className={buttonClass("secondary")}>
                Next <ChevronRight className="size-4" aria-hidden />
              </Link>
            )}
            <PrintButton />
          </>
        }
      />

      {user.role === "Admin" && !month.isCurrent && (
        <ActionForm action={refreezeReport} className="no-print mb-4 flex flex-wrap items-center gap-2 text-xs text-ink-2">
          <input type="hidden" name="month" value={month.key} />
          <SubmitButton
            variant="ghost"
            size="sm"
            confirm={
              r.frozenAt
                ? "Replace the frozen report with one built from today's data? The original figures are not kept."
                : undefined
            }
          >
            {r.frozenAt ? "Rebuild from current data" : "Freeze this report now"}
          </SubmitButton>
          <span>
            {r.frozenAt
              ? "Only if the frozen copy was wrong, for example a data source was down at month end."
              : "Stores the figures as they are now, so later changes do not alter this report."}
          </span>
        </ActionForm>
      )}

      {(r.demoSources.length > 0 || r.failingSources.length > 0) && (
        <p className="mb-6 rounded-md border border-warning bg-warning-wash px-3 py-2 text-sm">
          <strong className="font-semibold">Not for distribution as it stands.</strong>{" "}
          {r.demoSources.length > 0 && (
            <>Figures from {r.demoSources.map((id) => SOURCE_LABEL[id] ?? id).join(", ")} are sample data because those tools are not connected yet. </>
          )}
          {r.failingSources.length > 0 && (
            <>Data from {r.failingSources.map((id) => SOURCE_LABEL[id] ?? id).join(", ")} may be out of date because the last sync failed.</>
          )}
        </p>
      )}

      <section>
        <h2 className="border-b border-line pb-2 text-base font-semibold">Commentary</h2>
        {r.notes ? (
          <p className="mt-3 whitespace-pre-wrap text-sm">{r.notes}</p>
        ) : (
          <p className="no-print mt-3 text-sm text-ink-2">No commentary written yet for this month.</p>
        )}
        {user.role === "Admin" && (
          <details className="no-print mt-3">
            <summary className="cursor-pointer text-sm text-accent-ink hover:underline">
              {r.notes ? "Edit commentary" : "Add commentary"}
            </summary>
            <ActionForm action={saveReportNotes} className="mt-3 space-y-2">
              <input type="hidden" name="month" value={month.key} />
              <textarea name="notes" rows={6} maxLength={8000} defaultValue={r.notes} className={textareaClass}
                placeholder="What management should take from this month: the main risks, what you need from them, what changed."
                aria-label="Commentary" />
              <SubmitButton>Save commentary</SubmitButton>
            </ActionForm>
          </details>
        )}
      </section>

      <Section title="Vulnerability management">
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <Figure label="Open critical" value={formatNumber(m["vuln.open.critical"])} movement={vuln.critical} lowerIsBetter />
          <Figure label="Open high" value={formatNumber(m["vuln.open.high"])} movement={vuln.high} lowerIsBetter />
          <Figure
            label="Within remediation SLA"
            value={slaPct == null ? "–" : `${slaPct}%`}
            note={`${vuln.slaBreached} of ${vuln.slaTotal} open findings are overdue`}
          />
          <Figure label="Exploited in the wild" value={formatNumber(m["vuln.kev_open"])} note="open findings on the CISA KEV list" />
          <Figure label="New findings" value={formatNumber(vuln.newFindings)} note="first seen this month" />
          <Figure
            label="Findings fixed"
            value={formatNumber(vuln.fixed)}
            note={vuln.meanDaysToFix != null ? `${Math.round(vuln.meanDaysToFix)} days on average to fix` : "this month"}
          />
          <Figure label="Active exceptions" value={formatNumber(vuln.exceptions)} note="accepted for a fixed period" />
          <Figure
            label="Fixes confirmed by scan"
            value={formatNumber(vuln.verified ?? 0)}
            note={
              (vuln.unconfirmed ?? 0) > 0
                ? `${vuln.unconfirmed} more reported as fixed but not yet confirmed`
                : "remediation items closed this month"
            }
          />
        </div>
        {vuln.overdue.length > 0 && (
          <div className="mt-4 rounded-lg border border-line bg-surface">
            <p className="border-b border-line px-4 py-2 text-xs font-medium text-ink-2">Most pressing overdue vulnerabilities</p>
            <Table>
              <thead>
                <tr>
                  <Th>Vulnerability</Th>
                  <Th>Severity</Th>
                  <Th align="right">Assets overdue</Th>
                  <Th align="right">Oldest (days)</Th>
                </tr>
              </thead>
              <tbody>
                {vuln.overdue.map((v) => (
                  <tr key={v.id}>
                    <Td>
                      {v.name}
                      {v.kev === 1 && <span className="block text-xs text-ink-2">Known to be exploited</span>}
                    </Td>
                    <Td>
                      <SeverityBadge severity={v.severity} />
                    </Td>
                    <Td align="right">{v.breached}</Td>
                    <Td align="right">{Math.round((r.generatedAt - v.oldest) / DAY_MS)}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </div>
        )}
      </Section>

      <Section title="Detection and response">
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <Figure label="Alerts received" value={formatNumber(alertTotal)}
            note={`${detection.alertsBySource.reduce((s, a) => s + a.high, 0)} high or critical`} />
          <Figure label="Awaiting triage now" value={formatNumber(m["alerts.new"])} />
          <Figure label="Incidents this month" value={detection.incidents.filter((i) => i.openedAt >= month.start.getTime() && i.openedAt < month.end.getTime()).length} />
          <Figure label="Incidents open now" value={m["incidents.open"]} />
        </div>
        <div className="mt-4 grid gap-4 md:grid-cols-2">
          <div className="rounded-lg border border-line bg-surface p-4">
            <p className="text-xs font-medium text-ink-2">Alerts by source</p>
            {detection.alertsBySource.length === 0 ? (
              <p className="mt-2 text-sm text-ink-2">None received.</p>
            ) : (
              <ul className="mt-2 space-y-1 text-sm">
                {detection.alertsBySource.map((a) => (
                  <li key={a.source} className="flex justify-between gap-2">
                    <span>{SOURCE_LABEL[a.source] ?? a.source}</span>
                    <span className="tabular">{a.n}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div className="rounded-lg border border-line bg-surface p-4">
            <p className="text-xs font-medium text-ink-2">Outcome of alerts closed this month</p>
            {detection.outcomes.length === 0 ? (
              <p className="mt-2 text-sm text-ink-2">None closed.</p>
            ) : (
              <ul className="mt-2 space-y-1 text-sm">
                {detection.outcomes.map((o) => (
                  <li key={o.resolution ?? "none"} className="flex justify-between gap-2">
                    <span>{o.resolution ? titleCase(o.resolution) : "Closed automatically at source"}</span>
                    <span className="tabular">{o.n}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
        {detection.incidents.length > 0 && (
          <ul className="mt-4 space-y-3">
            {detection.incidents.map((i) => (
              <li key={i.id} className="break-inside-avoid rounded-lg border border-line bg-surface p-4 text-sm">
                <p className="flex flex-wrap items-center gap-2 font-medium">
                  {i.ref}: {i.title} <SeverityBadge severity={i.severity} /> <Badge>{titleCase(i.status)}</Badge>
                </p>
                <p className="mt-1 text-xs text-ink-2">
                  Opened {formatDate(i.openedAt)}
                  {i.closedAt && ` · closed ${formatDate(i.closedAt)}`}
                </p>
                {i.summary && <p className="mt-2">{i.summary}</p>}
                {i.lessons && <p className="mt-1 text-ink-2">Lessons: {i.lessons}</p>}
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="Posture">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <Figure label="Microsoft Secure Score" value={pctText(posture.m365.end)} movement={posture.m365} unit=" points" />
          <Figure label="Defender for Cloud secure score" value={pctText(posture.azure.end)} movement={posture.azure} unit=" points" />
          <Figure label="Users with MFA registered" value={pctText(posture.mfa.end)} movement={posture.mfa} unit=" points" />
        </div>
      </Section>

      <Section title="Governance">
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <Figure
            label="Routine tasks completed"
            value={taskPct == null ? "–" : `${taskPct}%`}
            note={`${governance.tasks.done} of ${governance.tasks.total} due this month${governance.tasks.late ? `, ${governance.tasks.late} late` : ""}`}
          />
          {(["critical", "high", "medium", "low"] as RiskLevel[]).slice(0, 3).map((level) => (
            <Figure key={level} label={`${RISK_LEVEL_LABEL[level]} residual risks`} value={governance.riskCounts[level]} />
          ))}
        </div>

        {governance.topRisks.length > 0 && (
          <div className="mt-4 rounded-lg border border-line bg-surface">
            <p className="border-b border-line px-4 py-2 text-xs font-medium text-ink-2">Highest residual risks</p>
            <Table>
              <thead>
                <tr>
                  <Th>Risk</Th>
                  <Th>Owner</Th>
                  <Th>Residual</Th>
                  <Th>Treatment</Th>
                </tr>
              </thead>
              <tbody>
                {governance.topRisks.map((risk) => {
                  const score = risk.residualLikelihood * risk.residualImpact;
                  const level = riskLevel(score);
                  return (
                    <tr key={risk.id}>
                      <Td>
                        {risk.ref} · {risk.title}
                      </Td>
                      <Td className="whitespace-nowrap">{risk.owner}</Td>
                      <Td>
                        <Badge tone={LEVEL_TONE[level]}>
                          {score} · {RISK_LEVEL_LABEL[level]}
                        </Badge>
                      </Td>
                      <Td className="text-ink-2">{risk.treatmentPlan ?? titleCase(risk.treatment)}</Td>
                    </tr>
                  );
                })}
              </tbody>
            </Table>
          </div>
        )}

        <div className="mt-4 rounded-lg border border-line bg-surface p-4">
          <p className="text-xs font-medium text-ink-2">Compliance progress</p>
          <ul className="mt-3 space-y-3">
            {governance.frameworks.map((fw) => (
              <li key={fw.slug} className="grid grid-cols-[minmax(0,1fr)_3rem] items-center gap-x-3 gap-y-1 md:grid-cols-[14rem_minmax(0,1fr)_3rem]">
                <span className="text-sm">{fw.name}</span>
                <span className="order-3 col-span-2 md:order-none md:col-span-1">
                  <Meter value={fw.percent ?? 0} label={`${fw.name} progress`} />
                </span>
                <span className="tabular text-right text-sm font-medium">{fw.percent == null ? "–" : `${fw.percent}%`}</span>
              </li>
            ))}
          </ul>
        </div>
      </Section>

      <p className="mt-8 text-xs text-muted">
        Sources: {r.scanner ?? "the vulnerability scanner"}, Microsoft Defender XDR, Defender for Cloud, Entra ID, Auvik and records kept in SecAnalyst.
        Month-over-month movements come from daily snapshots and are blank until a month has data at both ends.
      </p>
    </div>
  );
}
