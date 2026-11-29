import "server-only";
import { eq, sql } from "drizzle-orm";
import { requireUser } from "@/server/auth/guard";
import { getDb } from "@/server/db/client";
import { alerts, incidentEvents, incidents, playbooks } from "@/server/db/schema";

export async function listIncidents() {
  await requireUser();
  const db = getDb();
  return {
    incidents: db
      .select()
      .from(incidents)
      .orderBy(
        sql`CASE ${incidents.status} WHEN 'open' THEN 0 WHEN 'contained' THEN 1 WHEN 'resolved' THEN 2 ELSE 3 END, ${incidents.openedAt} DESC`,
      )
      .all(),
    playbooks: db.select().from(playbooks).orderBy(playbooks.name).all(),
  };
}

export async function getIncident(id: number) {
  await requireUser();
  const db = getDb();
  const incident = db.select().from(incidents).where(eq(incidents.id, id)).get();
  if (!incident) return null;
  return {
    incident,
    events: db
      .select()
      .from(incidentEvents)
      .where(eq(incidentEvents.incidentId, id))
      .orderBy(sql`${incidentEvents.at} DESC, ${incidentEvents.id} DESC`)
      .all(),
    playbook: incident.playbookSlug
      ? (db.select().from(playbooks).where(eq(playbooks.slug, incident.playbookSlug)).get() ?? null)
      : null,
    alerts: db.select().from(alerts).where(eq(alerts.incidentId, id)).all(),
  };
}
