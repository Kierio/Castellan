"use server";

import { eq } from "drizzle-orm";
import { z } from "zod";
import { audit } from "@/server/audit";
import { getDb } from "@/server/db/client";
import { assets } from "@/server/db/schema";
import { adminAction, f, UserError } from "./safe";

export const updateAsset = adminAction(
  "asset.update",
  z.object({
    id: f.id,
    criticality: z.enum(["low", "normal", "high", "critical"]),
    owner: f.optionalText(120),
    notes: f.optionalText(2000),
  }),
  async ({ id, ...values }, user) => {
    const db = getDb();
    const asset = db.select().from(assets).where(eq(assets.id, id)).get();
    if (!asset) throw new UserError("That asset no longer exists.");
    db.update(assets).set(values).where(eq(assets.id, id)).run();
    audit(user.email, "asset.updated", asset.hostname, { criticality: values.criticality });
    return { message: "Asset saved." };
  },
);
