"use server";

import { eq } from "drizzle-orm";
import { z } from "zod";
import { audit } from "@/server/audit";
import { getDb } from "@/server/db/client";
import { controls } from "@/server/db/schema";
import { CONTROL_STATUSES } from "@/server/domain/compliance";
import { adminAction, f, UserError } from "./safe";

export const updateControl = adminAction(
  "control.update",
  z.object({
    id: f.id,
    status: z.enum(CONTROL_STATUSES),
    owner: f.optionalText(120),
    evidence: f.optionalText(2000),
    notes: f.optionalText(2000),
  }),
  async ({ id, ...values }, user) => {
    const db = getDb();
    const control = db.select().from(controls).where(eq(controls.id, id)).get();
    if (!control) throw new UserError("That control no longer exists.");
    db.update(controls)
      .set({ ...values, reviewedAt: new Date(), updatedBy: user.name })
      .where(eq(controls.id, id))
      .run();
    audit(user.email, "control.updated", `${control.frameworkSlug} ${control.ref}`, {
      from: control.status,
      to: values.status,
    });
    return { message: `${control.ref} saved.` };
  },
);
