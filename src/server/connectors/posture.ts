import "server-only";
import { and, eq, lt } from "drizzle-orm";
import type { Db } from "@/server/db/client";
import { metricSnapshots, postureItems } from "@/server/db/schema";
import { dayKey } from "@/lib/format";
import { setSetting } from "@/server/settings";

export type PostureSource = "defender" | "azure" | "entra";

export type PostureInput = {
  kind: string;
  externalId: string;
  title: string;
  severity: number;
  resource?: string | null;
  detail?: Record<string, unknown> | null;
  url?: string | null;
};

type Writer = Pick<Db, "insert" | "update" | "delete">;

/**
 * Replace one kind of posture item for a source with the current set.
 * Items the source no longer reports are removed; first-seen dates survive.
 */
export function replacePostureItems(
  db: Writer,
  source: PostureSource,
  kind: string,
  items: PostureInput[],
  now: Date,
) {
  for (const item of items) {
    const values = {
      source,
      kind,
      externalId: item.externalId,
      title: item.title.slice(0, 300),
      severity: item.severity,
      resource: item.resource ?? null,
      detail: item.detail ? JSON.stringify(item.detail) : null,
      url: item.url ?? null,
      firstSeen: now,
      lastSeen: now,
    };
    db.insert(postureItems)
      .values(values)
      .onConflictDoUpdate({
        target: [postureItems.source, postureItems.kind, postureItems.externalId],
        set: {
          title: values.title,
          severity: values.severity,
          resource: values.resource,
          detail: values.detail,
          url: values.url,
          lastSeen: now,
        },
      })
      .run();
  }
  db.delete(postureItems)
    .where(and(eq(postureItems.source, source), eq(postureItems.kind, kind), lt(postureItems.lastSeen, now)))
    .run();
}

export function purgePosture(db: Writer, source: PostureSource) {
  db.delete(postureItems).where(eq(postureItems.source, source)).run();
}

/** Record a figure reported by a source (a secure score, a user count) for today. */
export function recordMetric(db: Writer, key: string, value: number, now: Date) {
  db.insert(metricSnapshots)
    .values({ day: dayKey(now), key, value })
    .onConflictDoUpdate({ target: [metricSnapshots.day, metricSnapshots.key], set: { value } })
    .run();
}

/** Keep the latest detailed reading (current, max, timestamp) for display. */
export function recordReading(key: string, reading: Record<string, unknown>) {
  setSetting(`reading.${key}`, reading);
}
