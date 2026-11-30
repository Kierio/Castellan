"use server";

import { and, eq, inArray, isNull, sql } from "drizzle-orm";
import { z } from "zod";
import { DAY_MS, formatDate } from "@/lib/format";
import { audit } from "@/server/audit";
import { applyAlertRule, relatedAlertsOf } from "@/server/connectors/alerts";
import { getDb } from "@/server/db/client";
import { alertRules, alerts, incidentEvents, incidents, playbooks } from "@/server/db/schema";
import { RULE_DEFAULT_MAX_SEVERITY, RULE_MAX_DAYS } from "@/server/domain/alert-rules";
import { openIncident } from "@/server/domain/incident-ops";
import { adminAction, f, UserError } from "./safe";

const MAX_BULK = 200;

/** The alert ids ticked in a bulk form (repeated `ids` fields). */
function idsFrom(formData: FormData): number[] {
  const ids = [
    ...new Set(
      formData
        .getAll("ids")
        .map((value) => Number(value))
        .filter((n) => Number.isInteger(n) && n > 0),
    ),
  ];
  if (ids.length === 0) throw new UserError("Select at least one alert first.");
  if (ids.length > MAX_BULK) throw new UserError(`Select ${MAX_BULK} alerts or fewer at a time.`);
  return ids;
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/**
 * Link alerts that are not yet part of an incident to one, moving untouched
 * ones to "investigating" and noting it on the incident timeline.
 */
function linkAlertsToIncident(ids: number[], incident: { id: number }, userName: string): string[] {
  if (ids.length === 0) return [];
  const db = getDb();
  const now = new Date();
  return db.transaction((tx) => {
    const free = and(inArray(alerts.id, ids), isNull(alerts.incidentId));
    const titles = tx.select({ title: alerts.title }).from(alerts).where(free).all().map((a) => a.title);
    if (titles.length === 0) return [];
    tx.update(alerts)
      .set({
        triage: "investigating",
        assignee: sql`coalesce(${alerts.assignee}, ${userName})`,
        triagedAt: now,
        triagedBy: userName,
      })
      .where(and(free, eq(alerts.triage, "new")))
      .run();
    tx.update(alerts).set({ incidentId: incident.id }).where(free).run();
    const shown = titles.slice(0, 10).join("; ");
    const more = titles.length > 10 ? ` and ${titles.length - 10} more` : "";
    tx.insert(incidentEvents)
      .values({
        incidentId: incident.id,
        at: now,
        author: userName,
        kind: "evidence",
        note: `${plural(titles.length, "alert")} linked: ${shown}${more}`,
      })
      .run();
    return titles;
  });
}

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

const BULK_OUTCOME_LABEL = {
  benign: "benign",
  false_positive: "false positive",
  true_positive: "true positive",
} as const;

export const bulkTriageAlerts = adminAction(
  "alert.bulk_triage",
  z.object({
    outcome: z.enum(["benign", "false_positive", "true_positive", "investigating"]),
    notes: f.optionalText(1000),
  }),
  async ({ outcome, notes }, user, formData) => {
    const ids = idsFrom(formData);
    const db = getDb();
    const now = new Date();
    const note = notes ? { notes: sql`coalesce(${alerts.notes} || char(10), '') || ${notes}` } : {};
    const changed =
      outcome === "investigating"
        ? db
            .update(alerts)
            .set({
              triage: "investigating",
              resolution: null,
              assignee: sql`coalesce(${alerts.assignee}, ${user.name})`,
              triagedAt: now,
              triagedBy: user.name,
              ...note,
            })
            .where(inArray(alerts.id, ids))
            .run().changes
        : db
            .update(alerts)
            .set({ triage: "closed", resolution: outcome, triagedAt: now, triagedBy: user.name, ...note })
            .where(inArray(alerts.id, ids))
            .run().changes;
    if (changed === 0) throw new UserError("Those alerts no longer exist.");
    audit(user.email, "alert.bulk_triaged", plural(changed, "alert"), { outcome, ids });
    return {
      message:
        outcome === "investigating"
          ? `${plural(changed, "alert")} marked as investigating.`
          : `${plural(changed, "alert")} closed as ${BULK_OUTCOME_LABEL[outcome]}.`,
    };
  },
);

export const promoteAlert = adminAction(
  "alert.promote",
  z.object({
    id: f.id,
    title: f.text(200),
    type: f.text(60),
    severity: z.coerce.number().int().min(1).max(4),
    includeRelated: z.string().optional(),
  }),
  async ({ id, title, type, severity, includeRelated }, user) => {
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

    if (includeRelated === "on") {
      // The same event is often reported by more than one tool; bring those along.
      const related = relatedAlertsOf(db, alert).filter((r) => r.incidentId == null);
      const linked = linkAlertsToIncident(related.map((r) => r.id), incident, user.name);
      if (linked.length > 0) audit(user.email, "alert.attached", incident.ref, { alerts: linked.length, related: true });
    }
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

export const bulkAttachAlerts = adminAction(
  "alert.bulk_attach",
  z.object({ incidentId: f.id }),
  async ({ incidentId }, user, formData) => {
    const ids = idsFrom(formData);
    const db = getDb();
    const incident = db.select().from(incidents).where(eq(incidents.id, incidentId)).get();
    if (!incident) throw new UserError("That incident no longer exists.");
    if (incident.status !== "open" && incident.status !== "contained") {
      throw new UserError(`${incident.ref} is ${incident.status}. Reopen it before adding alerts.`);
    }
    const linked = linkAlertsToIncident(ids, incident, user.name);
    if (linked.length === 0) throw new UserError("Those alerts are already part of an incident.");
    audit(user.email, "alert.attached", incident.ref, { alerts: linked.length, ids });
    const skipped = ids.length - linked.length;
    return {
      message: `${plural(linked.length, "alert")} linked to ${incident.ref}.${skipped > 0 ? ` ${skipped} already belonged to an incident.` : ""}`,
    };
  },
);

export const createAlertRule = adminAction(
  "alert_rule.create",
  z.object({
    name: f.text(120),
    source: z.enum(["", "defender", "azure", "entra", "auvik"]).optional(),
    titleContains: z.string().trim().min(3, "Use at least 3 characters").max(200),
    entityContains: f.optionalText(200),
    // High and critical alerts are only covered when someone chooses that.
    maxSeverity: z.coerce.number().int().min(0).max(4).default(RULE_DEFAULT_MAX_SEVERITY),
    reason: f.text(500),
    expiresAt: f.date,
  }),
  async (input, user) => {
    const db = getDb();
    const now = new Date();
    // End of the chosen day, so "until the 12th" includes the 12th.
    const expiresAt = new Date(input.expiresAt.getTime() + DAY_MS - 1);
    if (expiresAt.getTime() <= now.getTime()) throw new UserError("The expiry date must be in the future.");
    if (expiresAt.getTime() > now.getTime() + (RULE_MAX_DAYS + 1) * DAY_MS) {
      throw new UserError("A rule can run for at most one year. Renew it when it expires.");
    }
    const rule = db
      .insert(alertRules)
      .values({
        name: input.name,
        source: input.source ? input.source : null,
        titleContains: input.titleContains,
        entityContains: input.entityContains,
        maxSeverity: input.maxSeverity,
        reason: input.reason,
        expiresAt,
        createdAt: now,
        createdBy: user.name,
      })
      .returning()
      .get();
    const closed = db.transaction((tx) => applyAlertRule(tx, rule, now));
    audit(user.email, "alert_rule.created", rule.name, {
      source: rule.source,
      titleContains: rule.titleContains,
      entityContains: rule.entityContains,
      maxSeverity: rule.maxSeverity,
      expires: formatDate(expiresAt),
      closedNow: closed,
    });
    return {
      message:
        closed > 0
          ? `Rule saved until ${formatDate(expiresAt)}. It closed ${plural(closed, "alert")} already in the queue.`
          : `Rule saved until ${formatDate(expiresAt)}. Nothing in the queue matched it yet.`,
    };
  },
);

export const revokeAlertRule = adminAction("alert_rule.revoke", z.object({ id: f.id }), async ({ id }, user) => {
  const db = getDb();
  const rule = db.select().from(alertRules).where(eq(alertRules.id, id)).get();
  if (!rule) throw new UserError("That rule no longer exists.");
  if (rule.revokedAt) throw new UserError("That rule has already been revoked.");
  db.update(alertRules).set({ revokedAt: new Date() }).where(eq(alertRules.id, id)).run();
  audit(user.email, "alert_rule.revoked", rule.name, { matched: rule.matchCount });
  return { message: "Rule revoked. Alerts it already closed stay closed." };
});
