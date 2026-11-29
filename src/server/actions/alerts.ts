"use server";

import { eq } from "drizzle-orm";
import { z } from "zod";
import { audit } from "@/server/audit";
import { getDb } from "@/server/db/client";
import { alerts, incidentEvents, incidents, playbooks } from "@/server/db/schema";
import { openIncident } from "@/server/domain/incident-ops";
import { adminAction, f, UserError } from "./safe";

export const triageAlert = adminAction(
  "alert.triage",
  z.object({
    id: f.id,
    triage: z.enum(["new", "investigating", "closed"]),
    resolution: z.enum(["", "true_positive", "false_positive", "benign"]).optional(),
    assignee: f.optionalText(120),
    notes: f.optionalText(4000),
  }),
  async ({ id, triage, resolution, assignee, notes }, user) => {
    const db = getDb();
    const alert = db.select().from(alerts).where(eq(alerts.id, id)).get();
    if (!alert) throw new UserError("That alert no longer exists.");
    if (triage === "closed" && !resolution) {
      throw new UserError("Choose an outcome before closing: true positive, false positive or benign.");
    }
    db.update(alerts)
      .set({
        triage,
        resolution: triage === "closed" && resolution ? resolution : null,
        assignee: assignee ?? (triage === "investigating" ? user.name : null),
        notes,
        triagedAt: new Date(),
        triagedBy: user.name,
      })
      .where(eq(alerts.id, id))
      .run();
    audit(user.email, "alert.triaged", `${alert.source}:${alert.externalId}`, { from: alert.triage, to: triage, resolution });
    return { message: triage === "closed" ? "Alert closed." : "Alert updated." };
  },
);

export const promoteAlert = adminAction(
  "alert.promote",
  z.object({ id: f.id, title: f.text(200), type: f.text(60), severity: z.coerce.number().int().min(1).max(4) }),
  async ({ id, title, type, severity }, user) => {
    const db = getDb();
    const alert = db.select().from(alerts).where(eq(alerts.id, id)).get();
    if (!alert) throw new UserError("That alert no longer exists.");
    if (alert.incidentId) throw new UserError("This alert is already part of an incident.");
    const playbook = db.select().from(playbooks).where(eq(playbooks.slug, type)).get();

    const incident = await openIncident(
      { title, severity, type, playbookSlug: playbook?.slug ?? null, summary: null },
      user,
      `Raised from alert "${alert.title}".`,
    );
    db.update(alerts)
      .set({ incidentId: incident.id, triage: "investigating", assignee: user.name, triagedAt: new Date(), triagedBy: user.name })
      .where(eq(alerts.id, id))
      .run();
    return { redirectTo: `/incidents/${incident.id}` };
  },
);

export const attachAlert = adminAction(
  "alert.attach",
  z.object({ id: f.id, incidentId: f.id }),
  async ({ id, incidentId }, user) => {
    const db = getDb();
    const alert = db.select().from(alerts).where(eq(alerts.id, id)).get();
    const incident = db.select().from(incidents).where(eq(incidents.id, incidentId)).get();
    if (!alert || !incident) throw new UserError("That alert or incident no longer exists.");
    db.update(alerts)
      .set({ incidentId, triage: "investigating", triagedAt: new Date(), triagedBy: user.name })
      .where(eq(alerts.id, id))
      .run();
    db.insert(incidentEvents)
      .values({ incidentId, at: new Date(), author: user.name, kind: "evidence", note: `Alert linked: ${alert.title}` })
      .run();
    audit(user.email, "alert.attached", incident.ref, { alert: alert.title });
    return { message: `Linked to ${incident.ref}.` };
  },
);
