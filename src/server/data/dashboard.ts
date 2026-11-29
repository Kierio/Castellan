import "server-only";
import { sql } from "drizzle-orm";
import { dayKey, DAY_MS, formatShortDate } from "@/lib/format";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import type { Tone } from "@/components/ui";
import { requireUser } from "@/server/auth/guard";
import { getDb } from "@/server/db/client";
import { connectorState } from "@/server/db/schema";
import { computeMetrics } from "@/server/metrics";
import { getSetting } from "@/server/settings";

export type AttentionItem = { tone: Tone; title: string; detail: string; href: string };

type Reading = { current: number; max: number; at: number };
type IdentityReading = {
  users: number;
  mfaRegistered: number;
  globalAdmins: number;
  riskLicensed: boolean;
};

const TREND_KEYS = [
  "vuln.open.critical",
  "vuln.open.high",
  "score.m365",
  "score.azure",
  "vuln.sla_breached",
];

export async function getDashboard() {
  await requireUser();
  const db = getDb();
  const now = new Date();
  const t = now.getTime();
  const metrics = computeMetrics(now);

  // ── Trends from daily snapshots ──
  const since = dayKey(new Date(t - 90 * DAY_MS));
  const snapshots = db.all<{ day: string; key: string; value: number }>(
    sql`SELECT day, key, value FROM metric_snapshot WHERE day >= ${since} AND key IN (${sql.join(
      TREND_KEYS.map((k) => sql`${k}`),
      sql`, `,
    )}) ORDER BY day`,
  );
  const byDay = new Map<string, Record<string, number>>();
  for (const s of snapshots) {
    const row = byDay.get(s.day) ?? {};
    row[s.key] = s.value;
    byDay.set(s.day, row);
  }
  const trend = [...byDay.entries()].map(([day, values]) => {
    const [y, m, d] = day.split("-").map(Number);
    return {
      x: formatShortDate(new Date(y, m - 1, d)),
      critical: values["vuln.open.critical"] ?? null,
      high: values["vuln.open.high"] ?? null,
      m365: values["score.m365"] ?? null,
      azure: values["score.azure"] ?? null,
      breached: values["vuln.sla_breached"] ?? null,
    };
  });
  const spark = (pick: (row: (typeof trend)[number]) => number | null) =>
    trend.slice(-30).map(pick).filter((v): v is number => v != null);

  // ── Alerts per day, last 14 days ──
  const alertRows = db.all<{ day: string; n: number }>(
    sql`SELECT strftime('%Y-%m-%d', firstSeen / 1000, 'unixepoch', 'localtime') AS day, count(*) AS n FROM alert WHERE firstSeen >= ${t - 14 * DAY_MS} GROUP BY day`,
  );
  const alertsByDay = new Map(alertRows.map((r) => [r.day, r.n]));
  const alertDays = Array.from({ length: 14 }, (_, i) => {
    const date = new Date(t - (13 - i) * DAY_MS);
    return { x: formatShortDate(date), n: alertsByDay.get(dayKey(date)) ?? 0 };
  });

  // ── Things that need a decision today ──
  const attention: AttentionItem[] = [];
  const states = db.select().from(connectorState).all();
  for (const s of states.filter((s) => s.lastStatus === "error")) {
    attention.push({
      tone: "critical",
      title: `${SOURCE_LABEL[s.id] ?? s.id} sync is failing`,
      detail: s.lastError ?? "No detail recorded.",
      href: "/settings",
    });
  }
  for (const i of db.all<{ id: number; ref: string; title: string; severity: number }>(
    sql`SELECT id, ref, title, severity FROM incident WHERE status IN ('open', 'contained') ORDER BY severity DESC, openedAt LIMIT 3`,
  )) {
    attention.push({
      tone: i.severity >= 4 ? "critical" : "serious",
      title: `Open incident ${i.ref}`,
      detail: i.title,
      href: `/incidents/${i.id}`,
    });
  }
  for (const a of db.all<{ id: number; title: string; severity: number; source: string; entity: string | null }>(
    sql`SELECT id, title, severity, source, entity FROM alert WHERE triage = 'new' AND severity >= 3 ORDER BY severity DESC, firstSeen DESC LIMIT 4`,
  )) {
    attention.push({
      tone: a.severity >= 4 ? "critical" : "serious",
      title: a.title,
      detail: `New alert from ${SOURCE_LABEL[a.source] ?? a.source}${a.entity ? ` · ${a.entity}` : ""}`,
      href: `/alerts/${a.id}`,
    });
  }
  for (const v of db.all<{ id: number; name: string; n: number }>(
    sql`SELECT v.id AS id, v.name AS name, count(*) AS n FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId
        WHERE f.state != 'fixed' AND v.kev = 1
          AND NOT EXISTS (SELECT 1 FROM remediation r WHERE r.vulnerabilityId = v.id AND r.status IN ('open', 'in_progress'))
        GROUP BY v.id ORDER BY v.severity DESC, n DESC LIMIT 3`,
  )) {
    attention.push({
      tone: "critical",
      title: v.name,
      detail: `Exploited in the wild, ${v.n} affected asset${v.n === 1 ? "" : "s"}, no remediation raised`,
      href: `/vulnerabilities/${v.id}`,
    });
  }
  if (metrics["vuln.sla_breached"] > 0) {
    attention.push({
      tone: "serious",
      title: `${metrics["vuln.sla_breached"]} findings are past their remediation SLA`,
      detail: "Chase the owner, or record an exception with an expiry date.",
      href: "/vulnerabilities?sla=breached",
    });
  }
  const expiring =
    db.get<{ n: number }>(
      sql`SELECT count(*) AS n FROM exception WHERE revokedAt IS NULL AND expiresAt > ${t} AND expiresAt < ${t + 14 * DAY_MS}`,
    )?.n ?? 0;
  if (expiring > 0) {
    attention.push({
      tone: "warning",
      title: `${expiring} exception${expiring === 1 ? "" : "s"} expire${expiring === 1 ? "s" : ""} within 14 days`,
      detail: "Renew with fresh approval or remediate.",
      href: "/vulnerabilities/exceptions",
    });
  }
  if (metrics["tasks.overdue"] > 0) {
    attention.push({
      tone: "warning",
      title: `${metrics["tasks.overdue"]} recurring task${metrics["tasks.overdue"] === 1 ? " is" : "s are"} overdue`,
      detail: "Complete them or record why they were skipped.",
      href: "/tasks",
    });
  }
  const risksDue =
    db.get<{ n: number }>(
      sql`SELECT count(*) AS n FROM risk WHERE status != 'closed' AND reviewAt IS NOT NULL AND reviewAt < ${t}`,
    )?.n ?? 0;
  if (risksDue > 0) {
    attention.push({
      tone: "warning",
      title: `${risksDue} risk${risksDue === 1 ? " is" : "s are"} overdue for review`,
      detail: "Re-score and set the next review date.",
      href: "/risks",
    });
  }

  const dueToday =
    db.get<{ n: number }>(
      sql`SELECT count(*) AS n FROM task_instance WHERE completedAt IS NULL AND dueAt >= ${t} AND dueAt < ${t + DAY_MS}`,
    )?.n ?? 0;
  const highAlerts =
    db.get<{ n: number }>(sql`SELECT count(*) AS n FROM alert WHERE triage = 'new' AND severity >= 3`)?.n ?? 0;

  return {
    metrics,
    trend,
    sparks: {
      criticalHigh: trend
        .slice(-30)
        .filter((r) => r.critical != null && r.high != null)
        .map((r) => (r.critical as number) + (r.high as number)),
      breached: spark((r) => r.breached),
      m365: spark((r) => r.m365),
      azure: spark((r) => r.azure),
    },
    alertDays,
    attention,
    dueToday,
    highAlerts,
    scoreM365: getSetting<Reading | null>("reading.score.m365", null),
    scoreAzure: getSetting<Reading | null>("reading.score.azure", null),
    identity: getSetting<IdentityReading | null>("reading.identity", null),
    connectors: states,
  };
}
