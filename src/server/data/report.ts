import "server-only";
import { sql } from "drizzle-orm";
import { dayKey, DAY_MS } from "@/lib/format";
import { requireUser } from "@/server/auth/guard";
import { getDb } from "@/server/db/client";
import { connectorState, incidents, risks } from "@/server/db/schema";
import { riskLevel, type RiskLevel } from "@/server/domain/risk";
import { computeMetrics, exceptedSql, getSlaPolicy, slaDueSql } from "@/server/metrics";
import { getSetting } from "@/server/settings";
import { listFrameworks } from "./compliance";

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

export async function getMonthlyReport(monthParam: string | undefined) {
  await requireUser();
  const db = getDb();
  const now = new Date();
  const month = parseMonth(monthParam, now);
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
  const movement = (key: string) => ({ start: edge(key, "first"), end: edge(key, "last") });

  const fixed = db.get<{ n: number; days: number | null }>(
    sql`SELECT count(*) AS n, avg((fixedAt - firstSeen) * 1.0 / ${DAY_MS}) AS days FROM finding WHERE state = 'fixed' AND fixedAt >= ${s} AND fixedAt < ${e}`,
  );
  const sla = db.get<{ total: number; breached: number }>(
    sql`SELECT count(*) AS total, coalesce(sum(CASE WHEN due < ${t} THEN 1 ELSE 0 END), 0) AS breached FROM (
          SELECT ${slaDueSql(policy)} AS due FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId
          WHERE f.state != 'fixed' AND NOT ${exceptedSql(t)}
        ) WHERE due IS NOT NULL`,
  );
  const overdue = db.all<{ id: number; name: string; severity: number; kev: number; breached: number; oldest: number }>(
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

  return {
    month,
    generatedAt: now,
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
    },
    detection: { alertsBySource, outcomes, incidents: monthIncidents },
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
        .slice(0, 5),
      frameworks: await listFrameworks(),
    },
    notes: getSetting<string>(`report.notes.${month.key}`, ""),
    // A report must say so when any of its figures are samples or stale.
    demoSources: db
      .select()
      .from(connectorState)
      .all()
      .filter((c) => c.mode === "demo" && !["jira", "teams"].includes(c.id))
      .map((c) => c.id),
    failingSources: db
      .select()
      .from(connectorState)
      .all()
      .filter((c) => c.lastStatus === "error")
      .map((c) => c.id),
  };
}
