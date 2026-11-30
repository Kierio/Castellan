import "server-only";
import { eq, sql } from "drizzle-orm";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { dayKey, DAY_MS } from "@/lib/format";
import { notify } from "@/server/connectors/teams";
import { getDb } from "@/server/db/client";
import { connectorState, incidents, reportSnapshots, risks } from "@/server/db/schema";
import { compliancePercent, emptyCounts, type ControlStatus } from "@/server/domain/compliance";
import { riskLevel, type RiskLevel } from "@/server/domain/risk";
import { getEnv } from "@/server/env";
import { computeMetrics, exceptedSql, getSlaPolicy, slaDueSql } from "@/server/metrics";

// The monthly management report. Built from live data for the month in
// progress; frozen once a month closes, so last quarter's report still says
// what it said when it was issued.

/** "2026-11" → the month's bounds. Falls back to the current month. */
export function parseMonth(value: string | undefined, now = new Date()) {
  const match = /^(\d{4})-(\d{2})$/.exec(value ?? "");
  const year = match ? Number(match[1]) : now.getFullYear();
  const month = match ? Number(match[2]) - 1 : now.getMonth();
  const start = new Date(year, month, 1);
  const end = new Date(year, month + 1, 1);
  const key = `${start.getFullYear()}-${String(start.getMonth() + 1).padStart(2, "0")}`;
  const shift = (delta: number) => {
    const d = new Date(year, month + delta, 1);
    return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
  };
  return {
    key,
    start,
    end,
    label: new Intl.DateTimeFormat("en-GB", { month: "long", year: "numeric" }).format(start),
    previous: shift(-1),
    next: end.getTime() <= now.getTime() ? shift(1) : null,
    isCurrent: now >= start && now < end,
  };
}

type Movement = { start: number | null; end: number | null };

/** Plain data only (no Date objects), so a report survives being stored as JSON. */
export type MonthlyReport = {
  monthKey: string;
  generatedAt: number;
  /** Name of the vulnerability scanner the figures came from. */
  scanner: string;
  metrics: Record<string, number>;
  vuln: {
    critical: Movement;
    high: Movement;
    newFindings: number;
    fixed: number;
    meanDaysToFix: number | null;
    slaTotal: number;
    slaBreached: number;
    overdue: { id: number; name: string; severity: number; kev: number; breached: number; oldest: number }[];
    exceptions: number;
    /** Remediation items closed by a clean scan during the month. */
    verified: number;
    /** Reported as fixed but still seen by the scanner at the time of the report. */
    unconfirmed: number;
  };
  detection: {
    alertsBySource: { source: string; n: number; high: number }[];
    outcomes: { resolution: string | null; n: number }[];
    incidents: {
      id: number;
      ref: string;
      title: string;
      severity: number;
      status: string;
      openedAt: number;
      closedAt: number | null;
      summary: string | null;
      lessons: string | null;
    }[];
  };
  posture: { m365: Movement; azure: Movement; mfa: Movement };
  governance: {
    tasks: { total: number; done: number; late: number };
    riskCounts: Record<RiskLevel, number>;
    topRisks: {
      id: number;
      ref: string;
      title: string;
      owner: string;
      residualLikelihood: number;
      residualImpact: number;
      treatment: string;
      treatmentPlan: string | null;
    }[];
    frameworks: { slug: string; name: string; percent: number | null }[];
  };
  demoSources: string[];
  failingSources: string[];
};

export function buildMonthlyReport(monthKey: string, now: Date): MonthlyReport {
  const db = getDb();
  const month = parseMonth(monthKey, now);
  const s = month.start.getTime();
  const e = month.end.getTime();
  const t = now.getTime();
  const policy = getSlaPolicy();
  const n = (query: ReturnType<typeof sql>) => db.get<{ n: number }>(query)?.n ?? 0;

  // Figures at the start and end of the month, from daily snapshots.
  const edge = (key: string, which: "first" | "last") =>
    db.get<{ value: number }>(
      which === "first"
        ? sql`SELECT value FROM metric_snapshot WHERE key = ${key} AND day >= ${dayKey(month.start)} AND day < ${dayKey(month.end)} ORDER BY day ASC LIMIT 1`
        : sql`SELECT value FROM metric_snapshot WHERE key = ${key} AND day >= ${dayKey(month.start)} AND day < ${dayKey(month.end)} ORDER BY day DESC LIMIT 1`,
    )?.value ?? null;
  const movement = (key: string): Movement => ({ start: edge(key, "first"), end: edge(key, "last") });

  const fixed = db.get<{ n: number; days: number | null }>(
    sql`SELECT count(*) AS n, avg((fixedAt - firstSeen) * 1.0 / ${DAY_MS}) AS days FROM finding WHERE state = 'fixed' AND fixedAt >= ${s} AND fixedAt < ${e}`,
  );
  const sla = db.get<{ total: number; breached: number }>(
    sql`SELECT count(*) AS total, coalesce(sum(CASE WHEN due < ${t} THEN 1 ELSE 0 END), 0) AS breached FROM (
          SELECT ${slaDueSql(policy)} AS due FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId
          WHERE f.state != 'fixed' AND NOT ${exceptedSql(t)}
        ) WHERE due IS NOT NULL`,
  );
  const overdue = db.all<MonthlyReport["vuln"]["overdue"][number]>(
    sql`SELECT v.id AS id, v.name AS name, v.severity AS severity, v.kev AS kev, count(*) AS breached, min(f.firstSeen) AS oldest
        FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId
        WHERE f.state != 'fixed' AND ${slaDueSql(policy)} < ${t} AND NOT ${exceptedSql(t)}
        GROUP BY v.id ORDER BY v.kev DESC, v.severity DESC, breached DESC LIMIT 5`,
  );

  const alertsBySource = db.all<{ source: string; n: number; high: number }>(
    sql`SELECT source, count(*) AS n, sum(CASE WHEN severity >= 3 THEN 1 ELSE 0 END) AS high FROM alert
        WHERE firstSeen >= ${s} AND firstSeen < ${e} GROUP BY source ORDER BY n DESC`,
  );
  const outcomes = db.all<{ resolution: string | null; n: number }>(
    sql`SELECT resolution, count(*) AS n FROM alert WHERE triage = 'closed' AND triagedAt >= ${s} AND triagedAt < ${e} GROUP BY resolution`,
  );
  const monthIncidents = db
    .select()
    .from(incidents)
    .where(sql`(${incidents.openedAt} >= ${s} AND ${incidents.openedAt} < ${e}) OR (${incidents.closedAt} >= ${s} AND ${incidents.closedAt} < ${e}) OR ${incidents.status} IN ('open', 'contained')`)
    .orderBy(sql`${incidents.openedAt} DESC`)
    .all();

  const tasks = db.get<{ total: number; done: number; late: number }>(
    sql`SELECT count(*) AS total,
          coalesce(sum(CASE WHEN completedAt IS NOT NULL THEN 1 ELSE 0 END), 0) AS done,
          coalesce(sum(CASE WHEN completedAt > dueAt THEN 1 ELSE 0 END), 0) AS late
        FROM task_instance WHERE dueAt >= ${s} AND dueAt < ${e}`,
  );

  const riskCounts: Record<RiskLevel, number> = { low: 0, medium: 0, high: 0, critical: 0 };
  const activeRisks = db.select().from(risks).where(sql`${risks.status} != 'closed'`).all();
  for (const r of activeRisks) riskCounts[riskLevel(r.residualLikelihood * r.residualImpact)]++;

  const statusRows = db.all<{ slug: string; name: string; status: ControlStatus | null; n: number }>(
    sql`SELECT fw.slug AS slug, fw.name AS name, c.status AS status, count(c.id) AS n
        FROM framework fw LEFT JOIN control c ON c.frameworkSlug = fw.slug GROUP BY fw.slug, c.status ORDER BY fw.sort`,
  );
  const frameworks: MonthlyReport["governance"]["frameworks"] = [];
  for (const row of statusRows) {
    if (!frameworks.some((fw) => fw.slug === row.slug)) {
      const counts = emptyCounts();
      for (const r of statusRows) if (r.slug === row.slug && r.status) counts[r.status] = r.n;
      frameworks.push({ slug: row.slug, name: row.name, percent: compliancePercent(counts) });
    }
  }

  const states = db.select().from(connectorState).all();
  return {
    monthKey: month.key,
    generatedAt: t,
    scanner: SOURCE_LABEL[getEnv().vulnScanner],
    metrics: computeMetrics(now),
    vuln: {
      critical: movement("vuln.open.critical"),
      high: movement("vuln.open.high"),
      newFindings: n(sql`SELECT count(*) AS n FROM finding WHERE firstSeen >= ${s} AND firstSeen < ${e}`),
      fixed: fixed?.n ?? 0,
      meanDaysToFix: fixed?.days ?? null,
      slaTotal: sla?.total ?? 0,
      slaBreached: sla?.breached ?? 0,
      overdue,
      exceptions: n(sql`SELECT count(*) AS n FROM exception WHERE revokedAt IS NULL AND expiresAt > ${t}`),
      verified: n(sql`SELECT count(*) AS n FROM remediation WHERE verifiedAt >= ${s} AND verifiedAt < ${e}`),
      unconfirmed: n(sql`SELECT count(*) AS n FROM remediation WHERE status = 'awaiting_scan'`),
    },
    detection: {
      alertsBySource,
      outcomes,
      incidents: monthIncidents.map((i) => ({
        id: i.id,
        ref: i.ref,
        title: i.title,
        severity: i.severity,
        status: i.status,
        openedAt: i.openedAt.getTime(),
        closedAt: i.closedAt?.getTime() ?? null,
        summary: i.summary,
        lessons: i.lessons,
      })),
    },
    posture: {
      m365: movement("score.m365"),
      azure: movement("score.azure"),
      mfa: movement("identity.mfa_pct"),
    },
    governance: {
      tasks: tasks ?? { total: 0, done: 0, late: 0 },
      riskCounts,
      topRisks: activeRisks
        .sort((a, b) => b.residualLikelihood * b.residualImpact - a.residualLikelihood * a.residualImpact)
        .slice(0, 5)
        .map((r) => ({
          id: r.id,
          ref: r.ref,
          title: r.title,
          owner: r.owner,
          residualLikelihood: r.residualLikelihood,
          residualImpact: r.residualImpact,
          treatment: r.treatment,
          treatmentPlan: r.treatmentPlan,
        })),
      frameworks,
    },
    // A report must say so when any of its figures are samples or stale.
    demoSources: states.filter((c) => c.mode === "demo" && !["jira", "teams"].includes(c.id)).map((c) => c.id),
    failingSources: states.filter((c) => c.lastStatus === "error").map((c) => c.id),
  };
}

/** The frozen copy of a closed month's report, if one has been taken. */
export function loadFrozenReport(monthKey: string): { report: MonthlyReport; frozenAt: Date } | null {
  const row = getDb().select().from(reportSnapshots).where(eq(reportSnapshots.month, monthKey)).get();
  if (!row) return null;
  try {
    return { report: JSON.parse(row.data) as MonthlyReport, frozenAt: row.generatedAt };
  } catch {
    return null;
  }
}

/** Build and store a closed month's report, replacing any earlier copy. */
export function freezeReport(monthKey: string, now: Date): MonthlyReport {
  const report = buildMonthlyReport(monthKey, now);
  const data = JSON.stringify(report);
  getDb()
    .insert(reportSnapshots)
    .values({ month: monthKey, generatedAt: now, data })
    .onConflictDoUpdate({ target: reportSnapshots.month, set: { generatedAt: now, data } })
    .run();
  return report;
}

/**
 * Called by the scheduler. Once a month has closed, freeze its report and
 * announce it. Skipped when the app recorded nothing during that month
 * (a new installation has no last month to report on).
 */
export async function freezeDueReports(now: Date): Promise<string | null> {
  const previous = parseMonth(parseMonth(undefined, now).previous, now);
  const db = getDb();
  if (db.select().from(reportSnapshots).where(eq(reportSnapshots.month, previous.key)).get()) return null;
  const recorded =
    db.get<{ n: number }>(
      sql`SELECT count(*) AS n FROM metric_snapshot WHERE day >= ${dayKey(previous.start)} AND day < ${dayKey(previous.end)}`,
    )?.n ?? 0;
  if (recorded === 0) return null;

  const report = freezeReport(previous.key, now);
  const sample = report.demoSources.length > 0;
  await notify({
    kind: "report",
    title: `The ${previous.label} security report is ready`,
    text: sample
      ? "It includes sample data from tools that are not connected yet, so it is not ready to send on."
      : "It has been frozen as it stood at month end. Add your commentary before sending it on.",
    facts: [
      ["Open critical / high", `${report.metrics["vuln.open.critical"]} / ${report.metrics["vuln.open.high"]}`],
      ["Findings fixed", String(report.vuln.fixed)],
      ["Incidents", String(report.detection.incidents.length)],
    ],
    path: `/reports?month=${previous.key}`,
  });
  return previous.key;
}
