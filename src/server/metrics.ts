import "server-only";
import { sql, type SQL } from "drizzle-orm";
import { dayKey, DAY_MS } from "@/lib/format";
import type { ConnectorId } from "@/lib/connectors-meta";
import { hashSeed, rng } from "@/server/connectors/demo/org";
import { getDb } from "@/server/db/client";
import { DEFAULT_SLA, type SlaPolicy } from "@/server/domain/sla";
import { getSetting } from "@/server/settings";

export function getSlaPolicy(): SlaPolicy {
  return { ...DEFAULT_SLA, ...getSetting<Partial<SlaPolicy>>("sla.policy", {}) };
}

/**
 * SQL for a finding's remediation due time (ms), for queries that alias
 * `finding` as f and `vulnerability` as v. Mirrors slaDueAt() in domain/sla.ts.
 */
export function slaDueSql(p: SlaPolicy): SQL {
  const bySeverity = sql`CASE v.severity WHEN 4 THEN ${p.critical} WHEN 3 THEN ${p.high} WHEN 2 THEN ${p.medium} WHEN 1 THEN ${p.low} END`;
  return sql`(f.firstSeen + (CASE WHEN v.kev = 1 THEN min(${p.kev}, coalesce(${bySeverity}, ${p.kev})) ELSE ${bySeverity} END) * ${DAY_MS})`;
}

/** SQL that is true when a finding (alias f) is covered by a live exception. */
export function exceptedSql(now: number): SQL {
  return sql`EXISTS (SELECT 1 FROM exception e WHERE e.vulnerabilityId = f.vulnerabilityId AND (e.assetId IS NULL OR e.assetId = f.assetId) AND e.revokedAt IS NULL AND e.expiresAt > ${now})`;
}

const count = (query: SQL): number => (getDb().get<{ n: number }>(query)?.n ?? 0);

/** Figures the app derives itself. Source-reported figures are recorded by connectors. */
export function computeMetrics(now: Date): Record<string, number> {
  const db = getDb();
  const t = now.getTime();
  const policy = getSlaPolicy();
  const metrics: Record<string, number> = {
    "vuln.open.critical": 0,
    "vuln.open.high": 0,
    "vuln.open.medium": 0,
    "vuln.open.low": 0,
  };
  const names = ["", "low", "medium", "high", "critical"];
  for (const row of db.all<{ severity: number; n: number }>(
    sql`SELECT v.severity AS severity, count(*) AS n FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId WHERE f.state != 'fixed' GROUP BY v.severity`,
  )) {
    if (names[row.severity]) metrics[`vuln.open.${names[row.severity]}`] = row.n;
  }
  metrics["vuln.kev_open"] = count(
    sql`SELECT count(*) AS n FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId WHERE f.state != 'fixed' AND v.kev = 1`,
  );
  metrics["vuln.sla_breached"] = count(
    sql`SELECT count(*) AS n FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId WHERE f.state != 'fixed' AND ${slaDueSql(policy)} < ${t} AND NOT ${exceptedSql(t)}`,
  );
  metrics["alerts.new"] = count(sql`SELECT count(*) AS n FROM alert WHERE triage = 'new'`);
  metrics["alerts.open"] = count(sql`SELECT count(*) AS n FROM alert WHERE triage != 'closed'`);
  metrics["incidents.open"] = count(sql`SELECT count(*) AS n FROM incident WHERE status IN ('open', 'contained')`);
  metrics["tasks.overdue"] = count(
    sql`SELECT count(*) AS n FROM task_instance WHERE completedAt IS NULL AND dueAt < ${t}`,
  );
  return metrics;
}

/** Store today's derived figures so the dashboard can chart them over time. */
export function snapshotToday(now: Date) {
  const db = getDb();
  const day = dayKey(now);
  const metrics = computeMetrics(now);
  db.transaction((tx) => {
    for (const [key, value] of Object.entries(metrics)) {
      tx.run(
        sql`INSERT INTO metric_snapshot (day, key, value) VALUES (${day}, ${key}, ${value}) ON CONFLICT (day, key) DO UPDATE SET value = excluded.value`,
      );
    }
  });
}

/** Metric keys each connector owns, with how demo history should slope. */
const SCANNER_METRICS = [
  { key: "vuln.open.critical", past: 0.9, integer: true },
  { key: "vuln.open.high", past: 0.5, integer: true },
  { key: "vuln.open.medium", past: 0.2, integer: true },
  { key: "vuln.open.low", past: 0.05, integer: true },
  { key: "vuln.sla_breached", past: 0.4, integer: true },
  { key: "vuln.kev_open", past: 0.6, integer: true },
];

export const CONNECTOR_METRICS: Partial<Record<ConnectorId, { key: string; past: number; integer: boolean }[]>> = {
  tenable: SCANNER_METRICS,
  qualys: SCANNER_METRICS,
  defender: [{ key: "score.m365", past: -0.14, integer: false }],
  azure: [{ key: "score.azure", past: -0.1, integer: false }],
  entra: [
    { key: "identity.mfa_pct", past: -0.08, integer: false },
    { key: "identity.mfa_gap", past: 0.8, integer: true },
    { key: "identity.risky_users", past: 0, integer: true },
    { key: "identity.stale_users", past: 0.3, integer: true },
    { key: "identity.guests", past: -0.1, integer: true },
    { key: "identity.app_creds_expiring", past: 0, integer: true },
  ],
  auvik: [{ key: "network.devices", past: -0.03, integer: true }],
};

export function purgeConnectorMetrics(id: ConnectorId) {
  const db = getDb();
  for (const m of CONNECTOR_METRICS[id] ?? []) {
    db.run(sql`DELETE FROM metric_snapshot WHERE key = ${m.key}`);
  }
}

/**
 * Demo mode only: invent 90 days of plausible history ending at today's real
 * value, so trend charts have something to show before live data accumulates.
 */
export function backfillDemoHistory(id: ConnectorId, now: Date, days = 90) {
  const db = getDb();
  const today = dayKey(now);
  for (const m of CONNECTOR_METRICS[id] ?? []) {
    const existing = db.get<{ n: number }>(sql`SELECT count(*) AS n FROM metric_snapshot WHERE key = ${m.key}`)?.n ?? 0;
    const current = db.get<{ value: number }>(
      sql`SELECT value FROM metric_snapshot WHERE key = ${m.key} AND day = ${today}`,
    )?.value;
    if (existing > 1 || current == null) continue;
    const r = rng(hashSeed(m.key));
    db.transaction((tx) => {
      for (let d = 1; d <= days; d++) {
        // `past` is how much higher (or lower) the figure was 90 days ago,
        // as a fraction of today's value, with a little day-to-day noise.
        const drift = 1 + m.past * (d / days);
        const noise = 1 + (r() - 0.5) * 0.06;
        let value = current * drift * noise;
        if (m.integer) value = Math.max(0, Math.round(value));
        else value = Math.max(0, Math.min(100, Math.round(value * 10) / 10));
        const day = dayKey(new Date(now.getTime() - d * DAY_MS));
        tx.run(sql`INSERT OR IGNORE INTO metric_snapshot (day, key, value) VALUES (${day}, ${m.key}, ${value})`);
      }
    });
  }
}
