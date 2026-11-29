import "server-only";
import { and, eq, isNull, lt, or } from "drizzle-orm";
import { CONNECTOR_META, type ConnectorId } from "@/lib/connectors-meta";
import { audit } from "@/server/audit";
import { recomputeKevFlags } from "@/server/connectors/kev";
import { CONNECTORS, getConnector } from "@/server/connectors/registry";
import type { Connector, SyncMode } from "@/server/connectors/types";
import { getDb } from "@/server/db/client";
import { connectorState, syncRuns } from "@/server/db/schema";
import { backfillDemoHistory, purgeConnectorMetrics, snapshotToday } from "@/server/metrics";
import { dispatchAlertNotifications } from "./notify";

const LEASE_MS = 30 * 60_000;

/** Strip anything that could be a credential before an error is stored or shown. */
export function redact(message: string): string {
  return message
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, "Bearer [redacted]")
    .replace(/Basic\s+[A-Za-z0-9+/=]+/gi, "Basic [redacted]")
    .replace(/(accessKey|secretKey|api[_-]?key|token|sig|password|client_secret)=[^;&\s"']+/gi, "$1=[redacted]")
    .slice(0, 400);
}

export function modeOf(connector: Connector): SyncMode | "off" {
  if (connector.isConfigured()) return "live";
  return connector.hasDemo ? "demo" : "off";
}

/** Make sure every connector has a state row reflecting its current mode. */
export function ensureConnectorStates() {
  const db = getDb();
  for (const c of CONNECTORS) {
    db.insert(connectorState).values({ id: c.id, mode: modeOf(c) }).onConflictDoNothing().run();
  }
}

export type RunResult = { ok: boolean; message: string };

/**
 * Run one connector now. A lease row stops two runs of the same connector
 * overlapping. When a connector has moved between demo and live since its
 * last run, everything it wrote before is purged first so the two never mix.
 */
export async function runConnector(id: ConnectorId, actor: string): Promise<RunResult> {
  const connector = getConnector(id);
  if (!connector?.sync) return { ok: false, message: "This connector has nothing to sync." };
  const db = getDb();
  const name = CONNECTOR_META[id].name;
  ensureConnectorStates();

  const now = new Date();
  const leased = db
    .update(connectorState)
    .set({ leaseUntil: new Date(now.getTime() + LEASE_MS) })
    .where(
      and(
        eq(connectorState.id, id),
        or(isNull(connectorState.leaseUntil), lt(connectorState.leaseUntil, now)),
      ),
    )
    .run().changes;
  if (leased === 0) return { ok: false, message: `${name} is already syncing.` };

  const state = db.select().from(connectorState).where(eq(connectorState.id, id)).get();
  const mode = modeOf(connector);
  const next = new Date(now.getTime() + connector.intervalMinutes * 60_000);

  if (mode === "off") {
    if (state?.mode !== "off") {
      connector.purge?.();
      purgeConnectorMetrics(id);
    }
    db.update(connectorState)
      .set({ mode: "off", leaseUntil: null, nextRunAt: next, lastStatus: "never", lastError: null })
      .where(eq(connectorState.id, id))
      .run();
    return { ok: true, message: `${name} is switched off.` };
  }

  const modeChanged = state?.mode !== mode && state?.lastStatus !== "never";
  const run = db
    .insert(syncRuns)
    .values({ connector: id, mode, actor, startedAt: now, status: "running" })
    .returning({ id: syncRuns.id })
    .get();

  try {
    if (modeChanged) {
      connector.purge?.();
      purgeConnectorMetrics(id);
      audit(actor, "connector.mode_changed", id, { from: state?.mode, to: mode });
    }
    const summary = await connector.sync(mode, { now, cursor: state?.cursor ?? {} });
    if (id === "tenable") recomputeKevFlags();
    snapshotToday(now);
    if (mode === "demo") backfillDemoHistory(id, now);

    const finished = new Date();
    db.update(syncRuns)
      .set({ status: "ok", finishedAt: finished, summary: JSON.stringify(summary) })
      .where(eq(syncRuns.id, run.id))
      .run();
    db.update(connectorState)
      .set({
        mode,
        lastStatus: "ok",
        lastError: null,
        lastRunAt: finished,
        lastSuccessAt: finished,
        nextRunAt: next,
        leaseUntil: null,
      })
      .where(eq(connectorState.id, id))
      .run();

    // Notification failures are logged in the notification table, not here.
    await dispatchAlertNotifications(finished).catch(() => undefined);
    return { ok: true, message: `${name} synced (${mode === "demo" ? "demo data" : "live"}).` };
  } catch (error) {
    const message = redact(error instanceof Error ? error.message : String(error));
    const finished = new Date();
    db.update(syncRuns)
      .set({ status: "error", finishedAt: finished, error: message })
      .where(eq(syncRuns.id, run.id))
      .run();
    db.update(connectorState)
      .set({ mode, lastStatus: "error", lastError: message, lastRunAt: finished, nextRunAt: next, leaseUntil: null })
      .where(eq(connectorState.id, id))
      .run();
    console.error(`sync ${id} failed: ${message}`);
    return { ok: false, message: `${name} sync failed: ${message}` };
  }
}
