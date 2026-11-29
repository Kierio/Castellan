"use server";

import { eq, sql } from "drizzle-orm";
import { z } from "zod";
import { audit } from "@/server/audit";
import { getDb } from "@/server/db/client";
import { risks } from "@/server/db/schema";
import { RISK_CATEGORIES } from "@/server/domain/risk";
import { adminAction, f, UserError } from "./safe";

const riskSchema = z.object({
  id: z.string().optional(),
  title: f.text(160),
  description: f.optionalText(),
  category: z.enum(RISK_CATEGORIES),
  owner: f.text(120),
  likelihood: f.score,
  impact: f.score,
  residualLikelihood: f.score,
  residualImpact: f.score,
  treatment: z.enum(["mitigate", "accept", "transfer", "avoid"]),
  treatmentPlan: f.optionalText(),
  status: z.enum(["open", "treating", "accepted", "closed"]),
  reviewAt: f.optionalDate,
});

export const saveRisk = adminAction("risk.save", riskSchema, async (input, user) => {
  const db = getDb();
  const now = new Date();
  const { id, ...values } = input;
  if (values.residualLikelihood * values.residualImpact > values.likelihood * values.impact) {
    throw new UserError("The residual score cannot be higher than the inherent score.");
  }

  if (id) {
    const riskId = Number(id);
    const existing = db.select().from(risks).where(eq(risks.id, riskId)).get();
    if (!existing) throw new UserError("That risk no longer exists.");
    db.update(risks).set({ ...values, updatedAt: now }).where(eq(risks.id, riskId)).run();
    audit(user.email, "risk.updated", existing.ref);
    return { message: `${existing.ref} saved.` };
  }

  const next =
    (db.get<{ n: number }>(sql`SELECT coalesce(max(cast(substr(ref, 3) AS INTEGER)), 0) AS n FROM risk`)?.n ?? 0) + 1;
  const ref = `R-${String(next).padStart(3, "0")}`;
  const row = db
    .insert(risks)
    .values({ ...values, ref, createdAt: now, updatedAt: now })
    .returning({ id: risks.id })
    .get();
  audit(user.email, "risk.created", ref, { title: values.title });
  return { redirectTo: `/risks/${row.id}` };
});

export const deleteRisk = adminAction("risk.delete", z.object({ id: f.id }), async ({ id }, user) => {
  const db = getDb();
  const existing = db.select().from(risks).where(eq(risks.id, id)).get();
  if (!existing) throw new UserError("That risk no longer exists.");
  db.delete(risks).where(eq(risks.id, id)).run();
  audit(user.email, "risk.deleted", existing.ref, { title: existing.title });
  return { redirectTo: "/risks" };
});
