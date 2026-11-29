"use server";

import { eq } from "drizzle-orm";
import { z } from "zod";
import { titleCase } from "@/lib/format";
import { audit } from "@/server/audit";
import { getDb } from "@/server/db/client";
import { incidentEvents, incidents, playbooks } from "@/server/db/schema";
import { openIncident } from "@/server/domain/incident-ops";
import { adminAction, f, UserError } from "./safe";

const severity = z.coerce.number().int().min(1).max(4);

export const createIncident = adminAction(
  "incident.create",
  z.object({ title: f.text(200), severity, type: f.text(60), summary: f.optionalText(4000) }),
  async (input, user) => {
    const playbook = getDb().select().from(playbooks).where(eq(playbooks.slug, input.type)).get();
    const incident = await openIncident(
      { ...input, playbookSlug: playbook?.slug ?? null },
      user,
      "Raised manually.",
    );
    return { redirectTo: `/incidents/${incident.id}` };
  },
);

export const updateIncident = adminAction(
  "incident.update",
  z.object({
    id: f.id,
    title: f.text(200),
    severity,
    status: z.enum(["open", "contained", "resolved", "closed"]),
    lead: f.text(120),
    summary: f.optionalText(8000),
    rootCause: f.optionalText(8000),
    lessons: f.optionalText(8000),
  }),
  async ({ id, ...values }, user) => {
    const db = getDb();
    const incident = db.select().from(incidents).where(eq(incidents.id, id)).get();
    if (!incident) throw new UserError("That incident no longer exists.");
    const now = new Date();
    const finished = values.status === "resolved" || values.status === "closed";
    db.update(incidents)
      .set({ ...values, closedAt: finished ? (incident.closedAt ?? now) : null })
      .where(eq(incidents.id, id))
      .run();
    if (values.status !== incident.status) {
      db.insert(incidentEvents)
        .values({
          incidentId: id,
          at: now,
          author: user.name,
          kind: "status",
          note: `Status changed from ${titleCase(incident.status)} to ${titleCase(values.status)}.`,
        })
        .run();
    }
    audit(user.email, "incident.updated", incident.ref, { status: values.status });
    return { message: `${incident.ref} saved.` };
  },
);

export const addIncidentEvent = adminAction(
  "incident.event",
  z.object({ id: f.id, kind: z.enum(["note", "action", "evidence"]), note: f.text(4000) }),
  async ({ id, kind, note }, user) => {
    const db = getDb();
    const incident = db.select({ ref: incidents.ref }).from(incidents).where(eq(incidents.id, id)).get();
    if (!incident) throw new UserError("That incident no longer exists.");
    db.insert(incidentEvents).values({ incidentId: id, at: new Date(), author: user.name, kind, note }).run();
    audit(user.email, "incident.event_added", incident.ref, { kind });
    return { message: "Added to the timeline." };
  },
);

export const toggleIncidentStep = adminAction(
  "incident.step",
  z.object({ id: f.id, step: z.coerce.number().int().min(0).max(200), done: z.enum(["0", "1"]) }),
  async ({ id, step, done }, user) => {
    const db = getDb();
    const incident = db.select().from(incidents).where(eq(incidents.id, id)).get();
    if (!incident) throw new UserError("That incident no longer exists.");
    const progress = { ...incident.playbookProgress };
    if (done === "1") progress[String(step)] = { at: Date.now(), by: user.name };
    else delete progress[String(step)];
    db.update(incidents).set({ playbookProgress: progress }).where(eq(incidents.id, id)).run();
    return { message: done === "1" ? "Step completed." : "Step reopened." };
  },
);
