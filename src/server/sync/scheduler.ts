import "server-only";
import { eq, lt } from "drizzle-orm";
import { pruneAuthRows } from "@/server/auth/session";
import { pruneOldAlerts } from "@/server/connectors/alerts";
import { CONNECTORS } from "@/server/connectors/registry";
import { getDb } from "@/server/db/client";
import { runSeeds } from "@/server/db/seed";
import { connectorState, notifications, syncRuns } from "@/server/db/schema";
import { ensureTaskInstances } from "@/server/domain/task-instances";
import { snapshotToday } from "@/server/metrics";
import { sendDailyDigestIfDue } from "./notify";
import { ensureConnectorStates, runConnector } from "./runner";

const TICK_MS = 60_000;
const DAY = 86_400_000;

const globalForScheduler = globalThis as unknown as {
  __secanalystScheduler?: NodeJS.Timeout;
  __secanalystTicking?: boolean;
};

async function tick() {
  if (globalForScheduler.__secanalystTicking) return;
  globalForScheduler.__secanalystTicking = true;
  try {
    const db = getDb();
    ensureConnectorStates();
    for (const connector of CONNECTORS) {
      if (!connector.sync || connector.intervalMinutes === 0) continue;
      const state = db.select().from(connectorState).where(eq(connectorState.id, connector.id)).get();
      if (!state?.nextRunAt || state.nextRunAt.getTime() <= Date.now()) {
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
