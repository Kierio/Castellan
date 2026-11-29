import "server-only";
import { sql } from "drizzle-orm";
import { DAY_MS } from "@/lib/format";
import { requireUser } from "@/server/auth/guard";
import { getDb } from "@/server/db/client";
import { taskTemplates } from "@/server/db/schema";
import { ensureTaskInstances } from "@/server/domain/task-instances";
import type { Cadence } from "@/server/domain/tasks";

export type TaskItem = {
  id: number;
  title: string;
  description: string | null;
  cadence: Cadence;
  category: string;
  link: string | null;
  periodKey: string;
  dueAt: number;
  completedAt: number | null;
  completedBy: string | null;
  notes: string | null;
};

const SELECT = sql`SELECT i.id AS id, t.title AS title, t.description AS description, t.cadence AS cadence,
  t.category AS category, t.link AS link, i.periodKey AS periodKey, i.dueAt AS dueAt,
  i.completedAt AS completedAt, i.completedBy AS completedBy, i.notes AS notes
  FROM task_instance i JOIN task_template t ON t.id = i.templateId`;

/** Open work (this period's tasks plus anything missed) and what was done recently. */
export async function getTaskBoard() {
  await requireUser();
  const db = getDb();
  const now = new Date();
  ensureTaskInstances(now);
  const t = now.getTime();

  const open = db.all<TaskItem>(
    sql`${SELECT} WHERE i.completedAt IS NULL AND t.active = 1 AND i.dueAt >= ${t - 60 * DAY_MS} ORDER BY i.dueAt, t.title`,
  );
  const doneThisPeriod = db.all<TaskItem>(
    sql`${SELECT} WHERE i.completedAt IS NOT NULL AND i.dueAt >= ${t} ORDER BY i.completedAt DESC`,
  );
  return { open, doneThisPeriod, now: t };
}

export async function getTaskHistory(limit = 200) {
  await requireUser();
  return getDb().all<TaskItem>(
    sql`${SELECT} WHERE i.completedAt IS NOT NULL ORDER BY i.completedAt DESC LIMIT ${limit}`,
  );
}

export async function listTaskTemplates() {
  await requireUser();
  return getDb()
    .select()
    .from(taskTemplates)
    .orderBy(
      sql`CASE ${taskTemplates.cadence} WHEN 'daily' THEN 1 WHEN 'weekly' THEN 2 WHEN 'monthly' THEN 3 WHEN 'quarterly' THEN 4 ELSE 5 END, ${taskTemplates.title}`,
    )
    .all();
}
