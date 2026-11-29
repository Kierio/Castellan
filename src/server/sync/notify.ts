import "server-only";
import { and, eq, gte, inArray, isNull, sql } from "drizzle-orm";
import { dayKey, DAY_MS } from "@/lib/format";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { SEVERITY_LABEL, toSeverity } from "@/lib/severity";
import { notify } from "@/server/connectors/teams";
import { getDb } from "@/server/db/client";
import { alerts } from "@/server/db/schema";
import { computeMetrics } from "@/server/metrics";
import { getSetting, setSetting } from "@/server/settings";

export type NotifyPrefs = { alerts: boolean; minSeverity: number; digest: boolean };
export const DEFAULT_NOTIFY: NotifyPrefs = { alerts: true, minSeverity: 3, digest: true };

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

/** One summary per working day, sent on the first scheduler tick after 08:00. */
export async function sendDailyDigestIfDue(now: Date) {
  const prefs = getNotifyPrefs();
  const dow = now.getDay();
  if (!prefs.digest || dow === 0 || dow === 6 || now.getHours() < 8) return;
  const today = dayKey(now);
  if (getSetting("digest.lastDay", "") === today) return;
  setSetting("digest.lastDay", today);

  const m = computeMetrics(now);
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
      ["Overdue tasks", String(m["tasks.overdue"])],
    ],
    path: "/",
  });
}
