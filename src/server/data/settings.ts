import "server-only";
import { sql } from "drizzle-orm";
import { CONNECTOR_IDS, CONNECTOR_META } from "@/lib/connectors-meta";
import { requireAdmin } from "@/server/auth/guard";
import { getConnector } from "@/server/connectors/registry";
import { getDb } from "@/server/db/client";
import { auditLog, connectorState, notifications, syncRuns } from "@/server/db/schema";
import { getEnv } from "@/server/env";
import { getSlaPolicy } from "@/server/metrics";
import { getNotifyPrefs } from "@/server/sync/notify";
import { ensureConnectorStates } from "@/server/sync/runner";

export async function getConnectorSettings() {
  await requireAdmin("settings");
  const db = getDb();
  ensureConnectorStates();
  const states = new Map(db.select().from(connectorState).all().map((s) => [s.id, s]));
  return {
    connectors: CONNECTOR_IDS.map((id) => {
      const connector = getConnector(id);
      return {
        id,
        ...CONNECTOR_META[id],
        configured: connector?.isConfigured() ?? false,
        canSync: Boolean(connector?.sync) && (connector?.intervalMinutes ?? 0) > 0,
        intervalMinutes: connector?.intervalMinutes ?? 0,
        state: states.get(id) ?? null,
      };
    }),
    runs: db.select().from(syncRuns).orderBy(sql`${syncRuns.id} DESC`).limit(20).all(),
    authMode: getEnv().authMode,
    baseUrl: getEnv().APP_BASE_URL,
  };
}

export async function getPolicySettings() {
  await requireAdmin("settings");
  return {
    sla: getSlaPolicy(),
    notify: getNotifyPrefs(),
    notifications: getDb().select().from(notifications).orderBy(sql`${notifications.id} DESC`).limit(25).all(),
  };
}

export async function getAuditLog(page: number, pageSize = 50) {
  await requireAdmin("audit log");
  const db = getDb();
  const total = db.get<{ n: number }>(sql`SELECT count(*) AS n FROM audit_log`)?.n ?? 0;
  return {
    rows: db
      .select()
      .from(auditLog)
      .orderBy(sql`${auditLog.id} DESC`)
      .limit(pageSize)
      .offset((page - 1) * pageSize)
      .all(),
    total,
    pageCount: Math.max(1, Math.ceil(total / pageSize)),
  };
}

export async function getSampleCounts() {
  await requireAdmin("settings");
  const db = getDb();
  return {
    risks: db.get<{ n: number }>(sql`SELECT count(*) AS n FROM risk WHERE isSample = 1`)?.n ?? 0,
    incidents: db.get<{ n: number }>(sql`SELECT count(*) AS n FROM incident WHERE isSample = 1`)?.n ?? 0,
  };
}
