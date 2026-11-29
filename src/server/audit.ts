import "server-only";
import { getDb } from "@/server/db/client";
import { auditLog } from "@/server/db/schema";

/** Append-only record of sign-ins, denials, changes and sync runs. */
export function audit(
  actor: string,
  action: string,
  target?: string | null,
  detail?: Record<string, unknown>,
) {
  try {
    getDb()
      .insert(auditLog)
      .values({
        at: new Date(),
        actor,
        action,
        target: target ?? null,
        detail: detail ? JSON.stringify(detail) : null,
      })
      .run();
  } catch (error) {
    // Auditing must never break the action it records.
    console.error("audit write failed", error instanceof Error ? error.message : error);
  }
}
