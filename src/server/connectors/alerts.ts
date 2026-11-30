import "server-only";
import { and, eq, gt, gte, isNull, lt, lte, ne, sql } from "drizzle-orm";
import { DAY_MS } from "@/lib/format";
import type { Db } from "@/server/db/client";
import { alertRules, alerts, type AlertRow, type AlertRuleRow } from "@/server/db/schema";
import { firstMatchingRule, ruleApplies } from "@/server/domain/alert-rules";
import { assetKey } from "./assets";

export type AlertSource = "defender" | "azure" | "entra" | "auvik";

export type AlertInput = {
  externalId: string;
  kind: string;
  title: string;
  severity: number;
  category?: string | null;
  entity?: string | null;
  sourceStatus?: string | null;
  url?: string | null;
  detail?: Record<string, unknown> | null;
  firstSeen: Date;
  lastUpdated: Date;
  /** True when the source system considers the alert finished. */
  resolvedAtSource?: boolean;
};

type Writer = Pick<Db, "select" | "insert" | "update" | "delete">;

/**
 * Key used to recognise the same device or person across tools: the whole
 * address in lower case for a user, otherwise the same key assets use (short
 * lower-case hostname, or the IP address).
 */
export function entityKeyOf(entity: string | null | undefined): string | null {
  const value = (entity ?? "").trim();
  if (!value) return null;
  if (value.includes("@")) return value.toLowerCase();
  return assetKey(value);
}

/** Rules that are neither revoked nor expired, oldest first. */
export function loadActiveRules(db: Pick<Db, "select">, now: Date): AlertRuleRow[] {
  return db
    .select()
    .from(alertRules)
    .where(and(isNull(alertRules.revokedAt), gt(alertRules.expiresAt, now)))
    .orderBy(alertRules.id)
    .all();
}

/**
 * Close one alert on behalf of a rule, but only while nobody has touched it.
 * Returns true when the alert was closed.
 */
function closeByRule(db: Writer, alertId: number, rule: AlertRuleRow, now: Date): boolean {
  const note = `Closed by rule "${rule.name}": ${rule.reason}`;
  const closed = db
    .update(alerts)
    .set({
      triage: "closed",
      resolution: "benign",
      triagedAt: now,
      triagedBy: "rule",
      ruleId: rule.id,
      notes: sql`coalesce(${alerts.notes} || char(10), '') || ${note}`,
    })
    .where(and(eq(alerts.id, alertId), eq(alerts.triage, "new"), isNull(alerts.triagedAt)))
    .run().changes;
  if (closed === 0) return false;
  db.update(alertRules)
    .set({ matchCount: sql`${alertRules.matchCount} + 1`, lastMatchedAt: now })
    .where(eq(alertRules.id, rule.id))
    .run();
  return true;
}

/**
 * Insert or refresh alerts from one source. Local triage (status, notes,
 * assignee, incident link) is never overwritten, with two exceptions for
 * alerts nobody has touched: one is closed automatically once its source
 * resolves it, and one that a live suppression rule covers is closed as benign.
 */
export function upsertAlerts(db: Writer, source: AlertSource, items: AlertInput[], now: Date): number {
  const rules = loadActiveRules(db, now);
  for (const a of items) {
    const values = {
      source,
      externalId: a.externalId,
      kind: a.kind,
      title: a.title.slice(0, 300),
      severity: a.severity,
      category: a.category ?? null,
      entity: a.entity ?? null,
      entityKey: entityKeyOf(a.entity),
      sourceStatus: a.sourceStatus ?? null,
      url: a.url ?? null,
      detail: a.detail ? JSON.stringify(a.detail) : null,
      firstSeen: a.firstSeen,
      lastUpdated: a.lastUpdated,
    };
    const row = db
      .insert(alerts)
      .values(values)
      .onConflictDoUpdate({
        target: [alerts.source, alerts.externalId],
        set: {
          title: values.title,
          severity: values.severity,
          category: values.category,
          entity: values.entity,
          entityKey: values.entityKey,
          sourceStatus: values.sourceStatus,
          url: values.url,
          detail: values.detail,
          lastUpdated: values.lastUpdated,
        },
      })
      .returning({ id: alerts.id, triage: alerts.triage, triagedAt: alerts.triagedAt })
      .get();

    if (a.resolvedAtSource) {
      db.update(alerts)
        .set({
          triage: "closed",
          triagedAt: now,
          triagedBy: "sync",
          notes: sql`coalesce(${alerts.notes} || char(10), '') || 'Closed automatically: resolved at source.'`,
        })
        .where(and(eq(alerts.source, source), eq(alerts.externalId, a.externalId), eq(alerts.triage, "new")))
        .run();
      continue;
    }

    if (rules.length > 0 && row.triage === "new" && row.triagedAt == null) {
      const rule = firstMatchingRule(rules, { source, title: values.title, entity: values.entity, severity: values.severity }, now);
      if (rule) closeByRule(db, row.id, rule, now);
    }
  }
  return items.length;
}

/**
 * Apply one rule to the alerts already in the queue. Only new alerts nobody
 * has touched are closed. Returns how many were.
 */
export function applyAlertRule(db: Writer, rule: AlertRuleRow, now: Date): number {
  const candidates = db
    .select({ id: alerts.id, source: alerts.source, title: alerts.title, entity: alerts.entity, severity: alerts.severity })
    .from(alerts)
    .where(and(eq(alerts.triage, "new"), isNull(alerts.triagedAt), lte(alerts.severity, rule.maxSeverity)))
    .all();
  let closed = 0;
  for (const alert of candidates) {
    if (ruleApplies(rule, alert, now) && closeByRule(db, alert.id, rule, now)) closed++;
  }
  return closed;
}

/** How far either side of an alert another alert on the same entity counts as related. */
export const RELATED_WINDOW_DAYS = 14;

/**
 * Other alerts about the same device or person, from any source, first seen
 * within the window either side of this one. This is how the same event
 * reported by two tools is found.
 */
export function relatedAlertsOf(
  db: Pick<Db, "select">,
  alert: Pick<AlertRow, "id" | "entityKey" | "firstSeen">,
  windowDays = RELATED_WINDOW_DAYS,
): AlertRow[] {
  if (!alert.entityKey) return [];
  const span = windowDays * DAY_MS;
  return db
    .select()
    .from(alerts)
    .where(
      and(
        eq(alerts.entityKey, alert.entityKey),
        ne(alerts.id, alert.id),
        gte(alerts.firstSeen, new Date(alert.firstSeen.getTime() - span)),
        lte(alerts.firstSeen, new Date(alert.firstSeen.getTime() + span)),
      ),
    )
    .orderBy(sql`${alerts.firstSeen} DESC`)
    .limit(50)
    .all();
}

/**
 * For sources that return only what is currently active: anything this sync
 * did not mention, and nobody is working on, has cleared.
 */
export function closeMissingAlerts(db: Writer, source: AlertSource, seenIds: string[], now: Date) {
  const seen = new Set(seenIds);
  const open = db
    .select({ id: alerts.id, externalId: alerts.externalId })
    .from(alerts)
    .where(and(eq(alerts.source, source), eq(alerts.triage, "new")))
    .all();
  for (const row of open) {
    if (seen.has(row.externalId)) continue;
    db.update(alerts)
      .set({ triage: "closed", sourceStatus: "cleared", triagedAt: now, triagedBy: "sync" })
      .where(eq(alerts.id, row.id))
      .run();
  }
}

/** Drop closed alerts older than the retention window that are not part of an incident. */
export function pruneOldAlerts(db: Writer, now: Date, days = 180) {
  db.delete(alerts)
    .where(
      and(
        eq(alerts.triage, "closed"),
        sql`${alerts.incidentId} IS NULL`,
        lt(alerts.lastUpdated, new Date(now.getTime() - days * 86_400_000)),
      ),
    )
    .run();
}

export function purgeAlerts(db: Writer, source: AlertSource) {
  db.delete(alerts).where(eq(alerts.source, source)).run();
}
