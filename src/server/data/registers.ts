import "server-only";
import { eq } from "drizzle-orm";
import { requireUser } from "@/server/auth/guard";
import { getDb } from "@/server/db/client";
import { expiryWatches, policyDocs, suppliers } from "@/server/db/schema";
import {
  contractState,
  daysUntil,
  expiryState,
  SUPPLIER_CRITICALITIES,
  type ExpiryState,
} from "@/server/domain/registers";

const CRITICALITY_RANK = Object.fromEntries(SUPPLIER_CRITICALITIES.map((c, i) => [c, i])) as Record<string, number>;
const time = (d: Date | null) => d?.getTime() ?? Number.MAX_SAFE_INTEGER;

/** Suppliers with what needs attention first: overdue reviews and lapsed contracts, then contracts ending soon. */
export async function listSuppliers() {
  await requireUser();
  const now = Date.now();
  const rows = getDb()
    .select()
    .from(suppliers)
    .all()
    .map((s) => {
      const active = s.status === "active";
      const reviewOverdue = active && s.nextReviewAt != null && s.nextReviewAt.getTime() < now;
      const contract = active ? contractState(s.contractEnd, now) : "none";
      const rank = !active
        ? 9
        : reviewOverdue || contract === "passed"
          ? 0
          : contract === "soon"
            ? 1
            : s.nextReviewAt == null
              ? 2
              : 3;
      return { ...s, reviewOverdue, reviewUnscheduled: active && s.nextReviewAt == null, contract, rank };
    })
    .sort(
      (a, b) =>
        a.rank - b.rank ||
        CRITICALITY_RANK[b.criticality] - CRITICALITY_RANK[a.criticality] ||
        a.name.localeCompare(b.name),
    );
  return { rows, attention: rows.filter((r) => r.rank <= 1).length, now };
}

export async function getSupplier(id: number) {
  await requireUser();
  if (!Number.isInteger(id)) return null;
  return getDb().select().from(suppliers).where(eq(suppliers.id, id)).get() ?? null;
}

/** Policies with overdue reviews first, then drafts awaiting approval. Retired ones go last. */
export async function listPolicies() {
  await requireUser();
  const now = Date.now();
  const rows = getDb()
    .select()
    .from(policyDocs)
    .all()
    .map((p) => {
      const reviewOverdue = p.status === "approved" && p.nextReviewAt != null && p.nextReviewAt.getTime() < now;
      const rank =
        p.status === "retired" ? 9 : reviewOverdue ? 0 : p.status === "draft" ? 1 : p.nextReviewAt == null ? 2 : 3;
      return { ...p, reviewOverdue, reviewUnscheduled: p.status === "approved" && p.nextReviewAt == null, rank };
    })
    .sort((a, b) => a.rank - b.rank || time(a.nextReviewAt) - time(b.nextReviewAt) || a.title.localeCompare(b.title));
  return { rows, attention: rows.filter((r) => r.rank === 0).length, now };
}

export async function getPolicy(id: number) {
  await requireUser();
  if (!Number.isInteger(id)) return null;
  return getDb().select().from(policyDocs).where(eq(policyDocs.id, id)).get() ?? null;
}

const EXPIRY_RANK: Record<ExpiryState, number> = { expired: 0, urgent: 1, soon: 2, unknown: 3, ok: 4 };

/** Expiry dates, soonest first. Items the app could not read sit above the healthy ones. */
export async function listExpiryWatches() {
  await requireUser();
  const now = Date.now();
  const rows = getDb()
    .select()
    .from(expiryWatches)
    .all()
    .map((w) => {
      const state = expiryState(w.expiresAt, now);
      return { ...w, state, daysLeft: w.expiresAt ? daysUntil(w.expiresAt, now) : null };
    })
    .sort(
      (a, b) =>
        EXPIRY_RANK[a.state] - EXPIRY_RANK[b.state] ||
        time(a.expiresAt) - time(b.expiresAt) ||
        a.name.localeCompare(b.name),
    );
  return {
    rows,
    attention: rows.filter((r) => r.state === "expired" || r.state === "urgent" || r.state === "soon").length,
    now,
  };
}

export async function getExpiryWatch(id: number) {
  await requireUser();
  if (!Number.isInteger(id)) return null;
  return getDb().select().from(expiryWatches).where(eq(expiryWatches.id, id)).get() ?? null;
}

/** Totals for the tab strip. */
export async function getRegisterCounts() {
  await requireUser();
  const db = getDb();
  return {
    suppliers: db.select({ id: suppliers.id }).from(suppliers).all().length,
    policies: db.select({ id: policyDocs.id }).from(policyDocs).all().length,
    expiry: db.select({ id: expiryWatches.id }).from(expiryWatches).all().length,
  };
}
