import "server-only";
import { sql } from "drizzle-orm";
import { SEVERITY_LABEL, toSeverity } from "@/lib/severity";
import { audit } from "@/server/audit";
import type { SessionUser } from "@/server/auth/session";
import { notify } from "@/server/connectors/teams";
import { getDb } from "@/server/db/client";
import { incidentEvents, incidents } from "@/server/db/schema";

/** Open an incident, start its timeline, and tell the Teams channel. */
export async function openIncident(
  input: { title: string; severity: number; type: string; summary?: string | null; playbookSlug?: string | null },
  user: SessionUser,
  origin: string,
): Promise<{ id: number; ref: string }> {
  const db = getDb();
  const now = new Date();
  const year = now.getFullYear();
  const prefix = `INC-${year}-`;
  const last =
    db.get<{ n: number }>(
      sql`SELECT coalesce(max(cast(substr(ref, ${prefix.length + 1}) AS INTEGER)), 0) AS n FROM incident WHERE ref LIKE ${`${prefix}%`}`,
    )?.n ?? 0;
  const ref = `${prefix}${String(last + 1).padStart(3, "0")}`;

  const row = db
    .insert(incidents)
    .values({
      ref,
      title: input.title,
      severity: input.severity,
      type: input.type,
      lead: user.name,
      openedAt: now,
      summary: input.summary ?? null,
      playbookSlug: input.playbookSlug ?? null,
      playbookProgress: {},
    })
    .returning({ id: incidents.id })
    .get();
  db.insert(incidentEvents)
    .values({ incidentId: row.id, at: now, author: user.name, kind: "status", note: `Incident opened. ${origin}` })
    .run();
  audit(user.email, "incident.opened", ref, { title: input.title });

  await notify({
    kind: "incident",
    title: `Incident opened: ${ref}`,
    text: input.title,
    facts: [
      ["Severity", SEVERITY_LABEL[toSeverity(input.severity)]],
      ["Lead", user.name],
    ],
    path: `/incidents/${row.id}`,
  }).catch(() => false);

  return { id: row.id, ref };
}
