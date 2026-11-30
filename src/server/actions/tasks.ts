"use server";

import { eq } from "drizzle-orm";
import { z } from "zod";
import { audit } from "@/server/audit";
import { getDb } from "@/server/db/client";
import { taskInstances, taskTemplates } from "@/server/db/schema";
import { recordTaskEvidence, removeTaskEvidence } from "@/server/domain/control-evidence";
import { ensureTaskInstances } from "@/server/domain/task-instances";
import { CADENCES } from "@/server/domain/tasks";
import { adminAction, f, UserError } from "./safe";

export const completeTask = adminAction(
  "task.complete",
  z.object({ id: f.id, notes: f.optionalText(1000) }),
  async ({ id, notes }, user) => {
    const db = getDb();
    const instance = db.select().from(taskInstances).where(eq(taskInstances.id, id)).get();
    if (!instance) throw new UserError("That task no longer exists.");
    db.update(taskInstances)
      .set({ completedAt: new Date(), completedBy: user.name, notes })
      .where(eq(taskInstances.id, id))
      .run();
    // Completing a task is evidence for any control linked to it.
    recordTaskEvidence(id);
    audit(user.email, "task.completed", String(id), { period: instance.periodKey });
    return { message: "Marked done." };
  },
);

export const reopenTask = adminAction("task.reopen", z.object({ id: f.id }), async ({ id }, user) => {
  getDb()
    .update(taskInstances)
    .set({ completedAt: null, completedBy: null })
    .where(eq(taskInstances.id, id))
    .run();
  removeTaskEvidence(id);
  audit(user.email, "task.reopened", String(id));
  return { message: "Reopened." };
});

export const addTaskTemplate = adminAction(
  "task.template_add",
  z.object({
    title: f.text(160),
    description: f.optionalText(1000),
    cadence: z.enum(CADENCES as [string, ...string[]]),
    category: f.text(60),
  }),
  async (input, user) => {
    const db = getDb();
    db.insert(taskTemplates)
      .values({
        slug: `custom-${Date.now().toString(36)}`,
        title: input.title,
        description: input.description,
        cadence: input.cadence as (typeof CADENCES)[number],
        category: input.category,
      })
      .run();
    ensureTaskInstances(new Date());
    audit(user.email, "task.template_added", input.title);
    return { message: "Task added. It appears in the current period." };
  },
);

export const setTaskTemplateActive = adminAction(
  "task.template_active",
  z.object({ id: f.id, active: z.enum(["0", "1"]) }),
  async ({ id, active }, user) => {
    getDb().update(taskTemplates).set({ active: active === "1" }).where(eq(taskTemplates.id, id)).run();
    audit(user.email, active === "1" ? "task.template_enabled" : "task.template_disabled", String(id));
    return { message: active === "1" ? "Task switched on." : "Task switched off." };
  },
);
