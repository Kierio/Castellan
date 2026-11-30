import { and, eq, isNotNull, lt } from "drizzle-orm";
import { DAY_MS, startOfDay } from "@/lib/format";
import type { Db } from "@/server/db/client";
import { expiryWatches, policyDocs, suppliers } from "@/server/db/schema";

// Suppliers, policies and expiry dates: the records that sit between the
// tools. Rules and labels live here; queries for pages are in data/registers.

export const SUPPLIER_CRITICALITIES = ["low", "medium", "high", "critical"] as const;
export type SupplierCriticality = (typeof SUPPLIER_CRITICALITIES)[number];
export const SUPPLIER_STATUSES = ["active", "ended"] as const;

export const POLICY_STATUSES = ["draft", "approved", "retired"] as const;
export type PolicyStatus = (typeof POLICY_STATUSES)[number];
export const POLICY_STATUS_LABEL: Record<PolicyStatus, string> = {
  draft: "Draft",
  approved: "Approved",
  retired: "Retired",
};

export const EXPIRY_KINDS = ["certificate", "domain", "other"] as const;
export type ExpiryKind = (typeof EXPIRY_KINDS)[number];
export const EXPIRY_KIND_LABEL: Record<ExpiryKind, string> = {
  certificate: "TLS certificate",
  domain: "Domain name",
  other: "Other",
};

/** Suppliers and policies are reviewed once a year. */
export const REVIEW_MONTHS = 12;
/** Expiry dates are flagged this many days ahead … */
export const EXPIRY_SOON_DAYS = 30;
/** … and escalated at this many. */
export const EXPIRY_URGENT_DAYS = 7;
/** A supplier contract ending within this many days is flagged. */
export const CONTRACT_SOON_DAYS = 60;

/** The review date twelve months after `from`. */
export function nextReviewFrom(from: Date): Date {
  const next = new Date(from);
  next.setMonth(next.getMonth() + REVIEW_MONTHS);
  return next;
}

type When = Date | number | null | undefined;
const ms = (d: When): number | null => (d == null ? null : d instanceof Date ? d.getTime() : d);

/**
 * Calendar days from today to the day of `at`: 0 is today, negative is in the
 * past. Counted in days, not hours, so "expires on the 20th" reads the same
 * all day.
 */
export function daysUntil(at: Date | number, now: number): number {
  const day = startOfDay(new Date(ms(at) as number)).getTime();
  return Math.round((day - startOfDay(new Date(now)).getTime()) / DAY_MS);
}

export type ExpiryState = "expired" | "urgent" | "soon" | "ok" | "unknown";

export function expiryState(expiresAt: When, now: number): ExpiryState {
  const t = ms(expiresAt);
  if (t == null) return "unknown";
  if (t <= now) return "expired";
  const days = daysUntil(t, now);
  if (days <= EXPIRY_URGENT_DAYS) return "urgent";
  if (days <= EXPIRY_SOON_DAYS) return "soon";
  return "ok";
}

/** Warning level for notifications: 0 none · 1 thirty days · 2 seven days · 3 expired. */
export function expiryStage(expiresAt: When, now: number): 0 | 1 | 2 | 3 {
  const state = expiryState(expiresAt, now);
  return state === "expired" ? 3 : state === "urgent" ? 2 : state === "soon" ? 1 : 0;
}

export type ContractState = "none" | "passed" | "soon" | "ok";

export function contractState(contractEnd: When, now: number): ContractState {
  const t = ms(contractEnd);
  if (t == null) return "none";
  if (t <= now) return "passed";
  return daysUntil(t, now) <= CONTRACT_SOON_DAYS ? "soon" : "ok";
}

export type ExpiryAttention = { id: number; name: string; kind: ExpiryKind; expiresAt: Date };

/**
 * What in the registers needs someone today, for the dashboard and digest.
 * Not guarded: callers have already checked the session, or are the scheduler.
 */
export function registerAttention(db: Pick<Db, "select">, now: Date) {
  const t = now.getTime();
  const suppliersOverdue = db
    .select({ id: suppliers.id })
    .from(suppliers)
    .where(and(eq(suppliers.status, "active"), isNotNull(suppliers.nextReviewAt), lt(suppliers.nextReviewAt, now)))
    .all().length;
  const policiesOverdue = db
    .select({ id: policyDocs.id })
    .from(policyDocs)
    .where(and(eq(policyDocs.status, "approved"), isNotNull(policyDocs.nextReviewAt), lt(policyDocs.nextReviewAt, now)))
    .all().length;

  const dated = db
    .select({ id: expiryWatches.id, name: expiryWatches.name, kind: expiryWatches.kind, expiresAt: expiryWatches.expiresAt })
    .from(expiryWatches)
    .where(isNotNull(expiryWatches.expiresAt))
    .orderBy(expiryWatches.expiresAt)
    .all()
    .filter((row): row is ExpiryAttention => row.expiresAt != null);

  return {
    suppliersOverdue,
    policiesOverdue,
    expiringSoon: dated.filter((row) => {
      const state = expiryState(row.expiresAt, t);
      return state === "urgent" || state === "soon";
    }),
    expired: dated.filter((row) => expiryState(row.expiresAt, t) === "expired"),
  };
}
