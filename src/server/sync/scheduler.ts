import "server-only";
import { eq, lt } from "drizzle-orm";
import { pruneAuthRows } from "@/server/auth/session";
import { pruneOldAlerts } from "@/server/connectors/alerts";
import { CONNECTORS } from "@/server/connectors/registry";
import { getDb } from "@/server/db/client";
import { runSeeds } from "@/server/db/seed";
import { connectorState, notifications, syncRuns } from "@/server/db/schema";
import { dispatchExpiryNotifications, runExpiryChecks } from "@/server/domain/cert-check";
import { recordMeasureEvidence } from "@/server/domain/control-evidence";
import { ensureTaskInstances } from "@/server/domain/task-instances";
import { dayKey } from "@/lib/format";
import { snapshotToday } from "@/server/metrics";
import { freezeDueReports } from "@/server/reports/monthly";
import { getSetting, setSetting } from "@/server/settings";
import { sendDailyDigestIfDue } from "./notify";
import { ensureConnectorStates, modeOf, runConnector } from "./runner";

const TICK_MS = 60_000;
const DAY = 86_400_000;

const globalForScheduler = globalThis as unknown as {
  __secanalystScheduler?: NodeJS.Timeout;
  __secanalystTicking?: boolean;
};

/**
 * Jobs that need to happen once a day, not once a minute. Each is safe to
 * repeat, and one failing does not stop the others.
 */
async function runDailyJobs(now: Date) {
  const today = dayKey(now);
  if (getSetting("jobs.lastDay", "") === today) return;
  setSetting("jobs.lastDay", today);
  const jobs: [string, () => unknown][] = [
    // Freeze last month's report once the month has closed.
    ["report freeze", () => freezeDueReports(now)],
    // One reading a month against every control linked to a live measure.
    ["control evidence", () => recordMeasureEvidence(now)],
  ];
  for (const [name, job] of jobs) {
    try {
      await job();
    } catch (error) {
      console.error(`daily job "${name}" failed:`, error instanceof Error ? error.message : error);
    }
  }
}

/**
 * Should a connector run on this tick? Yes when it has never run, when its
 * schedule says so, or when its mode has changed since it last ran: adding
 * credentials or switching scanner takes effect on the first tick after a
 * restart, not whenever the schedule next comes round.
 */
export function isDue(
  state: { mode: string; nextRunAt: Date | null } | undefined,
  mode: string,
  now: number,
): boolean {
  if (!state) return true;
  if (state.mode !== mode) return true;
  return !state.nextRunAt || state.nextRunAt.getTime() <= now;
}

async function tick() {
  if (globalForScheduler.__secanalystTicking) return;
  globalForScheduler.__secanalystTicking = true;
  try {
    const db = getDb();
    ensureConnectorStates();
    for (const connector of CONNECTORS) {
      if (!connector.sync || connector.intervalMinutes === 0) continue;
      const state = db.select().from(connectorState).where(eq(connectorState.id, connector.id)).get();
      if (isDue(state, modeOf(connector), Date.now())) {
        await runConnector(connector.id, "scheduler");
      }
    }

    const now = new Date();
    ensureTaskInstances(now);
    snapshotToday(now);
    pruneAuthRows(now);
    pruneOldAlerts(db, now);
    db.delete(syncRuns).where(lt(syncRuns.startedAt, new Date(now.getTime() - 30 * DAY))).run();
    db.delete(notifications).where(lt(notifications.at, new Date(now.getTime() - 90 * DAY))).run();
    await runDailyJobs(now);
    // Certificate checks pace themselves (each item at most once every 20 hours).
    await runExpiryChecks(now).catch((error) => console.error("expiry checks failed:", error instanceof Error ? error.message : error));
    await dispatchExpiryNotifications(now).catch(() => undefined);
    await sendDailyDigestIfDue(now);
  } catch (error) {
    console.error("scheduler tick failed:", error instanceof Error ? error.message : error);
  } finally {
    globalForScheduler.__secanalystTicking = false;
  }
}

/**
 * Start the in-process scheduler. The app runs as a single instance, so one
 * timer is enough; connector leases guard against overlap if that changes.
 */
export function startScheduler() {
  if (globalForScheduler.__secanalystScheduler) return;
  runSeeds();
  ensureConnectorStates();
  ensureTaskInstances(new Date());
  const timer = setInterval(() => void tick(), TICK_MS);
  timer.unref?.();
  globalForScheduler.__secanalystScheduler = timer;
  setTimeout(() => void tick(), 1500).unref?.();
}
