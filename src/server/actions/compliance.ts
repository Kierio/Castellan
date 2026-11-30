"use server";

import { eq } from "drizzle-orm";
import { z } from "zod";
import { audit } from "@/server/audit";
import { getDb } from "@/server/db/client";
import { controlEvidence, controls, taskTemplates } from "@/server/db/schema";
import { THEME_KEYS } from "@/server/db/seed/themes";
import { CONTROL_STATUSES } from "@/server/domain/compliance";
import { copyControlToRelated, recordMeasureEvidence } from "@/server/domain/control-evidence";
import { MEASURE_KEYS } from "@/server/domain/measures";
import { adminAction, f, UserError } from "./safe";

/**
 * A link field left out of the form is not touched (the quick editor on the
 * framework page sends none of them); one sent empty is cleared.
 */
const link = z.string().trim().max(60).optional();

export const updateControl = adminAction(
  "control.update",
  z.object({
    id: f.id,
    status: z.enum(CONTROL_STATUSES),
    owner: f.optionalText(120),
    evidence: f.optionalText(2000),
    notes: f.optionalText(2000),
    theme: link,
    measure: link,
    taskTemplateId: link,
  }),
  async ({ id, theme, measure, taskTemplateId, ...values }, user) => {
    const db = getDb();
    const control = db.select().from(controls).where(eq(controls.id, id)).get();
    if (!control) throw new UserError("That control no longer exists.");

    const links: { theme?: string | null; measure?: string | null; taskTemplateId?: number | null } = {};
    if (theme !== undefined) {
      if (theme && !THEME_KEYS.includes(theme)) throw new UserError("That topic is not in the list.");
      links.theme = theme || null;
    }
    if (measure !== undefined) {
      if (measure && !MEASURE_KEYS.includes(measure)) throw new UserError("That measure is not in the list.");
      links.measure = measure || null;
    }
    if (taskTemplateId !== undefined) {
      const taskId = taskTemplateId ? Number(taskTemplateId) : null;
      if (taskId != null) {
        const exists = Number.isInteger(taskId)
          ? db.select({ id: taskTemplates.id }).from(taskTemplates).where(eq(taskTemplates.id, taskId)).get()
          : undefined;
        if (!exists) throw new UserError("That recurring task no longer exists.");
      }
      links.taskTemplateId = taskId;
    }

    db.update(controls)
      .set({ ...values, ...links, reviewedAt: new Date(), updatedBy: user.name })
      .where(eq(controls.id, id))
      .run();

    const changed: Record<string, unknown> = { from: control.status, to: values.status };
    if (links.theme !== undefined && links.theme !== control.theme) changed.topic = links.theme;
    if (links.measure !== undefined && links.measure !== control.measure) changed.measure = links.measure;
    if (links.taskTemplateId !== undefined && links.taskTemplateId !== control.taskTemplateId) {
      changed.task = links.taskTemplateId;
    }
    audit(user.email, "control.updated", `${control.frameworkSlug} ${control.ref}`, changed);
    return { message: `${control.ref} saved.` };
  },
);

export const addControlEvidence = adminAction(
  "control.evidence_add",
  z.object({ controlId: f.id, summary: f.text(1000) }),
  async ({ controlId, summary }, user) => {
    const db = getDb();
    const control = db.select().from(controls).where(eq(controls.id, controlId)).get();
    if (!control) throw new UserError("That control no longer exists.");
    db.insert(controlEvidence)
      .values({ controlId, at: new Date(), kind: "note", summary, createdBy: user.name })
      .run();
    audit(user.email, "control.evidence_added", `${control.frameworkSlug} ${control.ref}`);
    return { message: "Added to the evidence log." };
  },
);

export const deleteControlEvidence = adminAction(
  "control.evidence_delete",
  z.object({ id: f.id }),
  async ({ id }, user) => {
    const db = getDb();
    const entry = db.select().from(controlEvidence).where(eq(controlEvidence.id, id)).get();
    if (!entry) throw new UserError("That entry no longer exists.");
    // Task and measure entries are records of what happened; only notes are yours to remove.
    if (entry.kind !== "note") throw new UserError("Only notes can be removed from the evidence log.");
    const control = db.select().from(controls).where(eq(controls.id, entry.controlId)).get();
    db.delete(controlEvidence).where(eq(controlEvidence.id, id)).run();
    audit(user.email, "control.evidence_removed", control ? `${control.frameworkSlug} ${control.ref}` : String(id), {
      note: entry.summary.slice(0, 200),
    });
    return { message: "Note removed." };
  },
);

export const applyToRelated = adminAction(
  "control.apply_related",
  z.object({ id: f.id }),
  async ({ id }, user, formData) => {
    const db = getDb();
    const control = db.select().from(controls).where(eq(controls.id, id)).get();
    if (!control) throw new UserError("That control no longer exists.");
    const targets = formData
      .getAll("targets")
      .map((v) => Number(v))
      .filter((n) => Number.isInteger(n) && n > 0);
    if (targets.length === 0) throw new UserError("Tick at least one related control.");
    // Only controls that share this one's topic in another framework are changed.
    const updated = copyControlToRelated(id, targets, user.name);
    if (updated.length === 0) throw new UserError("None of those controls is related to this one.");
    audit(user.email, "control.applied_to_related", `${control.frameworkSlug} ${control.ref}`, {
      status: control.status,
      to: updated,
    });
    return { message: `Copied to ${updated.length} related control${updated.length === 1 ? "" : "s"}.` };
  },
);

export const captureMeasureEvidence = adminAction("control.evidence_capture", z.object({}), async (_input, user) => {
  const result = recordMeasureEvidence(new Date());
  audit(user.email, "control.evidence_captured", null, result);
  return {
    message:
      result.added > 0
        ? `Recorded ${result.added} reading${result.added === 1 ? "" : "s"} for this month.`
        : "Nothing to add: this month's readings are already recorded, or the measures have no data yet.",
  };
});
