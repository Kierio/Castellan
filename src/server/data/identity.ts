import "server-only";
import { sql } from "drizzle-orm";
import { DAY_MS } from "@/lib/format";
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
  // Added with the hygiene checks; absent on a reading taken before them.
  staleUsers?: number;
  guests?: number;
  guestsInactive?: number;
  appCredsExpiring?: number;
  signInDataAvailable?: boolean;
  appDataAvailable?: boolean;
};

export type StaleUserDetail = {
  lastSignIn?: number | null;
  daysInactive?: number | null;
  /** 0 when the directory gave no creation date. */
  created?: number;
  privileged?: boolean;
};

export type GuestDetail = {
  lastSignIn?: number | null;
  daysInactive?: number | null;
  created?: number;
  state?: string | null;
};

export type AppCredentialDetail = {
  credentialType?: "secret" | "certificate";
  expiresAt?: number;
  daysLeft?: number;
  keyId?: string;
  hint?: string | null;
};

const parse = <T,>(text: string | null): T => (text ? (JSON.parse(text) as T) : ({} as T));

export async function getIdentity() {
  await requireUser();
  const db = getDb();
  const now = Date.now();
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
    // Privileged accounts first, then the longest unused. Never-used accounts sort last.
    staleUsers: items
      .filter((i) => i.kind === "stale_user")
      .map((i) => ({ ...i, detail: parse<StaleUserDetail>(i.detail) }))
      .sort((a, b) => b.severity - a.severity || (b.detail.daysInactive ?? -1) - (a.detail.daysInactive ?? -1)),
    // Inactive guests first.
    guests: items
      .filter((i) => i.kind === "guest_user")
      .map((i) => ({ ...i, detail: parse<GuestDetail>(i.detail) }))
      .sort((a, b) => b.severity - a.severity || a.title.localeCompare(b.title)),
    // Soonest (or longest expired) first. Days left are counted from now, not
    // from the last sync, so the figure is right between syncs too.
    appCredentials: items
      .filter((i) => i.kind === "app_credential")
      .map((i) => {
        const detail = parse<AppCredentialDetail>(i.detail);
        const daysLeft = detail.expiresAt != null ? Math.ceil((detail.expiresAt - now) / DAY_MS) : detail.daysLeft;
        return { ...i, detail: { ...detail, daysLeft } };
      })
      .sort((a, b) => (a.detail.expiresAt ?? 0) - (b.detail.expiresAt ?? 0)),
  };
}
