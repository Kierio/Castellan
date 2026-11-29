import "server-only";
import { sql } from "drizzle-orm";
import { requireUser } from "@/server/auth/guard";
import { getDb } from "@/server/db/client";
import { alerts, postureItems } from "@/server/db/schema";
import { getSetting } from "@/server/settings";

type IdentityReading = {
  users: number;
  mfaRegistered: number;
  globalAdmins: number;
  riskLicensed: boolean;
  at: number;
};

const parse = <T,>(text: string | null): T => (text ? (JSON.parse(text) as T) : ({} as T));

export async function getIdentity() {
  await requireUser();
  const db = getDb();
  const items = db
    .select()
    .from(postureItems)
    .where(sql`${postureItems.source} IN ('entra', 'defender')`)
    .orderBy(sql`${postureItems.severity} DESC, ${postureItems.title}`)
    .all();

  return {
    reading: getSetting<IdentityReading | null>("reading.identity", null),
    score: getSetting<{ current: number; max: number; at: number } | null>("reading.score.m365", null),
    mfaGaps: items
      .filter((i) => i.kind === "mfa_gap")
      .map((i) => ({ ...i, detail: parse<{ isAdmin?: boolean }>(i.detail) })),
    roles: items
      .filter((i) => i.kind === "privileged_role")
      .map((i) => ({ ...i, detail: parse<{ role?: string; principalType?: string }>(i.detail) })),
    scoreActions: items
      .filter((i) => i.kind === "secure_score_action")
      .map((i) => ({ ...i, detail: parse<{ points?: number; max?: number; cost?: string; userImpact?: string }>(i.detail) }))
      .sort((a, b) => (b.detail.points ?? 0) - (a.detail.points ?? 0)),
    riskyUsers: db
      .select()
      .from(alerts)
      .where(sql`${alerts.source} = 'entra' AND ${alerts.triage} != 'closed'`)
      .orderBy(sql`${alerts.severity} DESC`)
      .all(),
  };
}
