import "server-only";
import { and, eq, lt, sql } from "drizzle-orm";
import type { Db } from "@/server/db/client";
import { alerts } from "@/server/db/schema";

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
 * Insert or refresh alerts from one source. Local triage (status, notes,
 * assignee, incident link) is never overwritten, with one exception: an alert
 * nobody has touched is closed automatically once its source resolves it.
 */
export function upsertAlerts(db: Writer, source: AlertSource, items: AlertInput[], now: Date): number {
  for (const a of items) {
    const values = {
      source,
      externalId: a.externalId,
      kind: a.kind,
      title: a.title.slice(0, 300),
      severity: a.severity,
      category: a.category ?? null,
      entity: a.entity ?? null,
      sourceStatus: a.sourceStatus ?? null,
      url: a.url ?? null,
      detail: a.detail ? JSON.stringify(a.detail) : null,
      firstSeen: a.firstSeen,
      lastUpdated: a.lastUpdated,
    };
    db.insert(alerts)
      .values(values)
      .onConflictDoUpdate({
        target: [alerts.source, alerts.externalId],
        set: {
          title: values.title,
          severity: values.severity,
          category: values.category,
          entity: values.entity,
          sourceStatus: values.sourceStatus,
          url: values.url,
          detail: values.detail,
          lastUpdated: values.lastUpdated,
        },
      })
      .run();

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
    }
  }
  return items.length;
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
