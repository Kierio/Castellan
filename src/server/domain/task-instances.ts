import "server-only";
import { eq } from "drizzle-orm";
import { getDb } from "@/server/db/client";
import { taskInstances, taskTemplates } from "@/server/db/schema";
import { periodFor } from "./tasks";

/** Create this period's instance of every active recurring task, if missing. */
export function ensureTaskInstances(now: Date) {
  const db = getDb();
  const templates = db.select().from(taskTemplates).where(eq(taskTemplates.active, true)).all();
  db.transaction((tx) => {
    for (const template of templates) {
      const period = periodFor(template.cadence, now);
      if (!period) continue;
      tx.insert(taskInstances)
        .values({ templateId: template.id, periodKey: period.key, dueAt: period.dueAt })
        .onConflictDoNothing()
        .run();
    }
  });
}
