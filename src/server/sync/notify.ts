import "server-only";
import { and, eq, gte, inArray, isNull, sql } from "drizzle-orm";
import { dayKey, DAY_MS, formatDate } from "@/lib/format";
import { CONNECTOR_META, SOURCE_LABEL, type ConnectorId } from "@/lib/connectors-meta";
import { SEVERITY_LABEL, toSeverity } from "@/lib/severity";
import { notify } from "@/server/connectors/teams";
import { getDb } from "@/server/db/client";
import { alerts, connectorState } from "@/server/db/schema";
import { computeMetrics, exceptedSql, getSlaPolicy, slaDueSql } from "@/server/metrics";
import { getSetting, setSetting } from "@/server/settings";

export type NotifyPrefs = {
  alerts: boolean;
  minSeverity: number;
  digest: boolean;
  /** One message when a vulnerability first goes past its remediation deadline. */
  breaches: boolean;
  /** A message when a connector starts failing, and another when it recovers. */
  connectors: boolean;
};
export const DEFAULT_NOTIFY: NotifyPrefs = { alerts: true, minSeverity: 3, digest: true, breaches: true, connectors: true };

export const getNotifyPrefs = (): NotifyPrefs => ({
  ...DEFAULT_NOTIFY,
  ...getSetting<Partial<NotifyPrefs>>("notify", {}),
});

const MAX_PER_RUN = 5;

/** Post new high-severity alerts to Teams, once each. */
export async function dispatchAlertNotifications(now: Date) {
  const prefs = getNotifyPrefs();
  if (!prefs.alerts) return;
  const db = getDb();
  const pending = db
    .select()
    .from(alerts)
    .where(
      and(
        isNull(alerts.notifiedAt),
        eq(alerts.triage, "new"),
        gte(alerts.severity, prefs.minSeverity),
        gte(alerts.firstSeen, new Date(now.getTime() - 2 * DAY_MS)),
      ),
    )
    .orderBy(sql`${alerts.severity} DESC, ${alerts.firstSeen} DESC`)
    .all();
  if (pending.length === 0) return;

  for (const alert of pending.slice(0, MAX_PER_RUN)) {
    await notify({
      kind: "alert",
      title: `${SEVERITY_LABEL[toSeverity(alert.severity)]} alert: ${alert.title}`,
      text: `New from ${SOURCE_LABEL[alert.source] ?? alert.source}.`,
      facts: [
        ["Severity", SEVERITY_LABEL[toSeverity(alert.severity)]],
        ...(alert.entity ? ([["Entity", alert.entity]] as [string, string][]) : []),
      ],
      path: `/alerts/${alert.id}`,
    });
  }
  if (pending.length > MAX_PER_RUN) {
    await notify({
      kind: "alert",
      title: `${pending.length - MAX_PER_RUN} more new alerts`,
      text: "Open the alert queue to see them all.",
      path: "/alerts",
    });
  }
  db.update(alerts)
    .set({ notifiedAt: now })
    .where(inArray(alerts.id, pending.map((a) => a.id)))
    .run();
}

type BreachRow = {
  id: number;
  name: string;
  severity: number;
  kev: number;
  devices: number;
  firstDue: number;
  latestDue: number;
  ref: string | null;
  owner: string | null;
  jiraKey: string | null;
};

/**
 * One Teams message per vulnerability when it first goes past its
 * remediation deadline. Each vulnerability is announced once per breach:
 * the marker is cleared when nothing is overdue any more, so a problem that
 * comes back is announced again. Breaches older than two days are marked
 * without a message, so switching this on never floods the channel.
 */
export async function dispatchBreachNotifications(now: Date) {
  const db = getDb();
  const t = now.getTime();
  const policy = getSlaPolicy();
  const breached = db.all<BreachRow>(
    sql`SELECT v.id AS id, v.name AS name, v.severity AS severity, v.kev AS kev,
          count(DISTINCT f.assetId) AS devices, min(${slaDueSql(policy)}) AS firstDue, max(${slaDueSql(policy)}) AS latestDue,
          (SELECT r.ref FROM remediation_vuln rv JOIN remediation r ON r.id = rv.remediationId
             WHERE rv.vulnerabilityId = v.id AND r.status IN ('open', 'in_progress', 'awaiting_scan') LIMIT 1) AS ref,
          (SELECT r.owner FROM remediation_vuln rv JOIN remediation r ON r.id = rv.remediationId
             WHERE rv.vulnerabilityId = v.id AND r.status IN ('open', 'in_progress', 'awaiting_scan') LIMIT 1) AS owner,
          (SELECT r.jiraKey FROM remediation_vuln rv JOIN remediation r ON r.id = rv.remediationId
             WHERE rv.vulnerabilityId = v.id AND r.status IN ('open', 'in_progress', 'awaiting_scan') LIMIT 1) AS jiraKey
        FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId
        WHERE f.state != 'fixed' AND v.breachNotifiedAt IS NULL AND ${slaDueSql(policy)} < ${t} AND NOT ${exceptedSql(t)}
        GROUP BY v.id ORDER BY v.kev DESC, v.severity DESC, devices DESC`,
  );

  // Nothing overdue any more: clear the marker so a recurrence is announced.
  db.run(
    sql`UPDATE vulnerability SET breachNotifiedAt = NULL WHERE breachNotifiedAt IS NOT NULL AND NOT EXISTS (
          SELECT 1 FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId
          WHERE f.vulnerabilityId = vulnerability.id AND f.state != 'fixed' AND ${slaDueSql(policy)} < ${t} AND NOT ${exceptedSql(t)})`,
  );
  if (breached.length === 0) return;

  if (getNotifyPrefs().breaches) {
    const fresh = breached.filter((b) => b.latestDue >= t - 2 * DAY_MS);
    for (const b of fresh.slice(0, MAX_PER_RUN)) {
      await notify({
        kind: "breach",
        title: `Past its deadline: ${b.name}`,
        text: `${b.devices} device${b.devices === 1 ? " is" : "s are"} still affected${b.kev ? ", and it is being exploited in the wild" : ""}.`,
        facts: [
          ["Severity", SEVERITY_LABEL[toSeverity(b.severity)]],
          ["Deadline", formatDate(b.latestDue)],
          ["Remediation", b.ref ? `${b.ref} · ${b.owner}${b.jiraKey ? ` · ${b.jiraKey}` : ""}` : "None raised"],
        ],
        path: `/vulnerabilities/${b.id}`,
      });
    }
    if (fresh.length > MAX_PER_RUN) {
      await notify({
        kind: "breach",
        title: `${fresh.length - MAX_PER_RUN} more vulnerabilities went past their deadline`,
        text: "Open the list filtered to past-deadline findings to see them all.",
        path: "/vulnerabilities?sla=breached",
      });
    }
  }
  db.run(
    sql`UPDATE vulnerability SET breachNotifiedAt = ${t} WHERE id IN (${sql.join(breached.map((b) => sql`${b.id}`), sql`, `)})`,
  );
}

/**
 * Tell Teams when a connector starts failing, once per failure streak, and
 * again when it recovers. A broken sync otherwise looks like a quiet day.
 */
export async function notifyConnectorOutcome(id: ConnectorId, ok: boolean, detail: string, now: Date) {
  // Teams cannot report its own failure.
  if (id === "teams") return;
  const db = getDb();
  const state = db.select().from(connectorState).where(eq(connectorState.id, id)).get();
  if (!state) return;
  const name = CONNECTOR_META[id].name;
  const prefs = getNotifyPrefs();

  if (!ok && !state.failNotifiedAt) {
    db.update(connectorState).set({ failNotifiedAt: now }).where(eq(connectorState.id, id)).run();
    if (prefs.connectors) {
      await notify({
        kind: "sync",
        title: `${name} sync is failing`,
        text: "Figures from this source are going stale until it is fixed.",
        facts: [["Error", detail.slice(0, 300)]],
        path: "/settings",
      });
    }
  } else if (ok && state.failNotifiedAt) {
    db.update(connectorState).set({ failNotifiedAt: null }).where(eq(connectorState.id, id)).run();
    if (prefs.connectors) {
      await notify({
        kind: "sync",
        title: `${name} sync has recovered`,
        text: `It had been failing since ${formatDate(state.failNotifiedAt)}.`,
        path: "/settings",
      });
    }
  }
}

/** One summary per working day, sent on the first scheduler tick after 08:00. */
export async function sendDailyDigestIfDue(now: Date) {
  const prefs = getNotifyPrefs();
  const dow = now.getDay();
  if (!prefs.digest || dow === 0 || dow === 6 || now.getHours() < 8) return;
  const today = dayKey(now);
  if (getSetting("digest.lastDay", "") === today) return;
  setSetting("digest.lastDay", today);

  const m = computeMetrics(now);
  const db = getDb();
  const failing = db.select().from(connectorState).where(eq(connectorState.lastStatus, "error")).all();
  const unconfirmed =
    db.get<{ n: number }>(sql`SELECT count(*) AS n FROM remediation WHERE status = 'awaiting_scan'`)?.n ?? 0;
  await notify({
    kind: "digest",
    title: `Security digest for ${today}`,
    text: "Where things stand this morning.",
    facts: [
      ["New alerts", String(m["alerts.new"])],
      ["Open incidents", String(m["incidents.open"])],
      ["Critical / high vulnerabilities", `${m["vuln.open.critical"]} / ${m["vuln.open.high"]}`],
      ["Past SLA", String(m["vuln.sla_breached"])],
      ["Exploited in the wild (KEV)", String(m["vuln.kev_open"])],
      ["Fixes waiting for a scan to confirm", String(unconfirmed)],
      ["Overdue tasks", String(m["tasks.overdue"])],
      ...(failing.length
        ? ([["Sources failing", failing.map((s) => SOURCE_LABEL[s.id] ?? s.id).join(", ")]] as [string, string][])
        : []),
    ],
    path: "/",
  });
}
