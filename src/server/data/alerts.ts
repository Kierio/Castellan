import "server-only";
import { and, eq, inArray, sql, type SQL } from "drizzle-orm";
import { requireUser } from "@/server/auth/guard";
import { assetKey } from "@/server/connectors/assets";
import { getDb } from "@/server/db/client";
import { alerts, assets, incidents, playbooks } from "@/server/db/schema";

export type AlertFilters = { triage?: string; source?: string; severity?: string; q?: string };

export async function listAlerts(filters: AlertFilters, page: number, pageSize = 30) {
  await requireUser();
  const db = getDb();
  const where: SQL[] = [];
  const triage = filters.triage ?? "new";
  if (triage === "new" || triage === "investigating" || triage === "closed") {
    where.push(eq(alerts.triage, triage));
  }
  if (filters.source && ["defender", "azure", "entra", "auvik"].includes(filters.source)) {
    where.push(eq(alerts.source, filters.source as "defender"));
  }
  if (filters.severity === "3plus") where.push(sql`${alerts.severity} >= 3`);
  if (filters.q) {
    const like = `%${filters.q}%`;
    where.push(sql`(${alerts.title} LIKE ${like} OR ${alerts.entity} LIKE ${like})`);
  }
  const condition = where.length ? and(...where) : undefined;

  const total = db.select({ n: sql<number>`count(*)` }).from(alerts).where(condition).get()?.n ?? 0;
  const rows = db
    .select()
    .from(alerts)
    .where(condition)
    .orderBy(sql`${alerts.severity} DESC, ${alerts.firstSeen} DESC`)
    .limit(pageSize)
    .offset((page - 1) * pageSize)
    .all();

  const incidentIds = [...new Set(rows.map((r) => r.incidentId).filter((id): id is number => id != null))];
  const linked = incidentIds.length
    ? db.select({ id: incidents.id, ref: incidents.ref }).from(incidents).where(inArray(incidents.id, incidentIds)).all()
    : [];
  const refById = new Map(linked.map((i) => [i.id, i.ref]));

  const counts = { new: 0, investigating: 0, closed: 0 };
  for (const row of db.all<{ triage: keyof typeof counts; n: number }>(
    sql`SELECT triage, count(*) AS n FROM alert GROUP BY triage`,
  )) {
    counts[row.triage] = row.n;
  }

  return {
    rows: rows.map((r) => ({ ...r, incidentRef: r.incidentId ? (refById.get(r.incidentId) ?? null) : null })),
    total,
    pageCount: Math.max(1, Math.ceil(total / pageSize)),
    counts,
    triage,
  };
}

export async function getAlert(id: number) {
  await requireUser();
  const db = getDb();
  const alert = db.select().from(alerts).where(eq(alerts.id, id)).get();
  if (!alert) return null;
  const incident = alert.incidentId
    ? (db.select().from(incidents).where(eq(incidents.id, alert.incidentId)).get() ?? null)
    : null;
  // If the alert names a machine we know, link to it.
  const key = alert.entity && !alert.entity.includes("@") ? assetKey(alert.entity) : null;
  const asset = key ? (db.select().from(assets).where(eq(assets.key, key)).get() ?? null) : null;
  const openIncidents = db
    .select({ id: incidents.id, ref: incidents.ref, title: incidents.title })
    .from(incidents)
    .where(inArray(incidents.status, ["open", "contained"]))
    .all();
  const playbookList = db.select({ slug: playbooks.slug, name: playbooks.name }).from(playbooks).all();
  let detail: Record<string, unknown> | null = null;
  try {
    detail = alert.detail ? (JSON.parse(alert.detail) as Record<string, unknown>) : null;
  } catch {
    detail = null;
  }
  return { alert, detail, incident, asset, openIncidents, playbooks: playbookList };
}
