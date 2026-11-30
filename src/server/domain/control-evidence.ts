import "server-only";
import { and, eq, inArray, isNotNull, ne } from "drizzle-orm";
import { getDb } from "@/server/db/client";
import { controlEvidence, controls, taskInstances, taskTemplates } from "@/server/db/schema";
import { isDrifting, MEASURE_STATE_LABEL, measureState } from "./compliance";
import { evaluateMeasures, getMeasure } from "./measures";

// The evidence log for controls. Entries arrive three ways: a linked
// recurring task is completed, a linked live measure is read once a month,
// or someone writes a note.

/** Local calendar month as YYYY-MM. */
export function monthKey(d: Date): string {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
}

/**
 * A recurring task was completed: add an entry to every control linked to
 * its template. Safe to call twice; the entries for that completion are
 * replaced, not duplicated. Returns how many controls received one.
 */
export function recordTaskEvidence(instanceId: number): number {
  const db = getDb();
  const instance = db.select().from(taskInstances).where(eq(taskInstances.id, instanceId)).get();
  if (!instance?.completedAt) return 0;
  const template = db.select().from(taskTemplates).where(eq(taskTemplates.id, instance.templateId)).get();
  if (!template) return 0;
  const linked = db
    .select({ id: controls.id })
    .from(controls)
    .where(eq(controls.taskTemplateId, template.id))
    .all();
  const ref = String(instanceId);
  const by = instance.completedBy ?? "Unknown";
  const note = instance.notes?.trim();
  const summary =
    `Recurring task done: ${template.title} (${instance.periodKey}), by ${by}.` + (note ? ` Note: ${note}` : "");

  db.transaction((tx) => {
    tx.delete(controlEvidence).where(and(eq(controlEvidence.kind, "task"), eq(controlEvidence.ref, ref))).run();
    for (const control of linked) {
      tx.insert(controlEvidence)
        .values({ controlId: control.id, at: instance.completedAt as Date, kind: "task", summary, ref, createdBy: by })
        .run();
    }
  });
  return linked.length;
}

/** A completed task was reopened: its evidence entries no longer stand. */
export function removeTaskEvidence(instanceId: number): number {
  return getDb()
    .delete(controlEvidence)
    .where(and(eq(controlEvidence.kind, "task"), eq(controlEvidence.ref, String(instanceId))))
    .run().changes;
}

/**
 * Record this month's reading for every control linked to a live measure.
 * One entry per control, measure and calendar month, so it can be called as
 * often as you like. A measure with no data yet is skipped and picked up on
 * a later call.
 */
export function recordMeasureEvidence(now: Date): { added: number; controls: number } {
  const db = getDb();
  const linked = db
    .select({ id: controls.id, measure: controls.measure })
    .from(controls)
    .where(isNotNull(controls.measure))
    .all();
  if (linked.length === 0) return { added: 0, controls: 0 };

  const month = monthKey(now);
  const existing = new Set(
    db
      .select({ controlId: controlEvidence.controlId, ref: controlEvidence.ref })
      .from(controlEvidence)
      .where(eq(controlEvidence.kind, "measure"))
      .all()
      .map((e) => `${e.controlId}|${e.ref}`),
  );
  const pending = linked.filter((c) => !existing.has(`${c.id}|${c.measure}:${month}`));
  if (pending.length === 0) return { added: 0, controls: linked.length };

  const readings = evaluateMeasures(db, now, pending.map((c) => c.measure));
  let added = 0;
  db.transaction((tx) => {
    for (const control of pending) {
      const measure = getMeasure(control.measure);
      const reading = measure ? readings.get(measure.key) : undefined;
      if (!measure || !reading || reading.value === null) continue;
      const verdict = measure.targetLabel === "No set target" ? "" : ` ${MEASURE_STATE_LABEL[measureState(reading.met)]}.`;
      tx.insert(controlEvidence)
        .values({
          controlId: control.id,
          at: now,
          kind: "measure",
          summary: `${measure.label}: ${reading.display} (target: ${measure.targetLabel.toLowerCase()}).${verdict} ${reading.detail}`,
          ref: `${measure.key}:${month}`,
          createdBy: "SecAnalyst",
        })
        .run();
      added++;
    }
  });
  return { added, controls: linked.length };
}

/**
 * Controls recorded as in place whose linked measure is not met, for the
 * dashboard's attention list. Not guarded: call it from a guarded query.
 */
export function listDriftingControls(now: Date) {
  const db = getDb();
  const inPlace = db
    .select()
    .from(controls)
    .where(and(eq(controls.status, "implemented"), isNotNull(controls.measure)))
    .orderBy(controls.frameworkSlug, controls.sort)
    .all();
  if (inPlace.length === 0) return [];
  const readings = evaluateMeasures(db, now, inPlace.map((c) => c.measure));
  return inPlace.flatMap((c) => {
    const measure = getMeasure(c.measure);
    const reading = measure ? readings.get(measure.key) : undefined;
    if (!measure || !reading || !isDrifting(c.status, reading.met)) return [];
    return [
      {
        id: c.id,
        frameworkSlug: c.frameworkSlug,
        ref: c.ref,
        title: c.title,
        measure: measure.label,
        detail: reading.detail,
        href: `/compliance/${c.frameworkSlug}/${c.id}`,
      },
    ];
  });
}

/** Controls in other frameworks that share a control's topic. */
export function relatedControlIds(controlId: number): number[] {
  const db = getDb();
  const source = db.select().from(controls).where(eq(controls.id, controlId)).get();
  if (!source?.theme) return [];
  return db
    .select({ id: controls.id })
    .from(controls)
    .where(and(eq(controls.theme, source.theme), ne(controls.frameworkSlug, source.frameworkSlug)))
    .all()
    .map((c) => c.id);
}

/**
 * Copy one control's status, owner and evidence text to related controls.
 * Targets that are not related (a different topic, or the same framework)
 * are ignored, so a crafted request cannot overwrite arbitrary controls.
 * Returns the references that were updated.
 */
export function copyControlToRelated(sourceId: number, targetIds: number[], by: string): string[] {
  const db = getDb();
  const source = db.select().from(controls).where(eq(controls.id, sourceId)).get();
  if (!source) return [];
  const allowed = new Set(relatedControlIds(sourceId));
  const ids = [...new Set(targetIds)].filter((id) => allowed.has(id));
  if (ids.length === 0) return [];
  const targets = db.select().from(controls).where(inArray(controls.id, ids)).all();
  db.update(controls)
    .set({ status: source.status, owner: source.owner, evidence: source.evidence, reviewedAt: new Date(), updatedBy: by })
    .where(inArray(controls.id, ids))
    .run();
  return targets.map((t) => `${t.frameworkSlug} ${t.ref}`);
}
