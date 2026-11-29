import "server-only";
import { eq, sql } from "drizzle-orm";
import { requireUser } from "@/server/auth/guard";
import { getDb } from "@/server/db/client";
import { risks } from "@/server/db/schema";

export async function listRisks(filter: { status?: string } = {}) {
  await requireUser();
  const db = getDb();
  const now = Date.now();
  const rows = db
    .select()
    .from(risks)
    .orderBy(sql`${risks.residualLikelihood} * ${risks.residualImpact} DESC, ${risks.ref}`)
    .all()
    .map((r) => ({
      ...r,
      reviewOverdue: r.status !== "closed" && r.reviewAt != null && r.reviewAt.getTime() < now,
    }));
  if (filter.status === "all") return rows;
  if (filter.status) return rows.filter((r) => r.status === filter.status);
  return rows.filter((r) => r.status !== "closed");
}

export async function getRisk(id: number) {
  await requireUser();
  return getDb().select().from(risks).where(eq(risks.id, id)).get() ?? null;
}
