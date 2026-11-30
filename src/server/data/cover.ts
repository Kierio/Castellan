import "server-only";
import { sql } from "drizzle-orm";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { requireUser } from "@/server/auth/guard";
import { coverActive, getCover } from "@/server/cover";
import { getDb } from "@/server/db/client";
import { connectorState, playbooks } from "@/server/db/schema";

/** Everything someone covering for the analyst needs on one page. */
export async function getCoverBrief() {
  const user = await requireUser();
  const db = getDb();
  const now = new Date();
  const cover = getCover();
  return {
    user,
    cover,
    active: coverActive(cover, now),
    incidents: db.all<{ id: number; ref: string; title: string; severity: number; status: string; openedAt: number }>(
      sql`SELECT id, ref, title, severity, status, openedAt FROM incident WHERE status IN ('open', 'contained') ORDER BY severity DESC, openedAt`,
    ),
    alerts: db.all<{ id: number; title: string; severity: number; source: string; entity: string | null; firstSeen: number }>(
      sql`SELECT id, title, severity, source, entity, firstSeen FROM alert WHERE triage = 'new' AND severity >= 3
          ORDER BY severity DESC, firstSeen DESC LIMIT 15`,
    ),
    otherNewAlerts:
      db.get<{ n: number }>(sql`SELECT count(*) AS n FROM alert WHERE triage = 'new' AND severity < 3`)?.n ?? 0,
    failing: db
      .select()
      .from(connectorState)
      .all()
      .filter((s) => s.lastStatus === "error")
      .map((s) => SOURCE_LABEL[s.id] ?? s.id),
    playbooks: db.select().from(playbooks).orderBy(playbooks.name).all(),
    now: now.getTime(),
  };
}
