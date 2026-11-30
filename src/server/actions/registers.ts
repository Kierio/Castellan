"use server";

import { eq } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { z } from "zod";
import { DAY_MS, formatDate } from "@/lib/format";
import { audit } from "@/server/audit";
import { getDb } from "@/server/db/client";
import { expiryWatches, policyDocs, suppliers } from "@/server/db/schema";
import { CertCheckError, checkAndStore, validateCertTarget } from "@/server/domain/cert-check";
import {
  EXPIRY_KINDS,
  nextReviewFrom,
  POLICY_STATUSES,
  SUPPLIER_CRITICALITIES,
  SUPPLIER_STATUSES,
} from "@/server/domain/registers";
import { adminAction, f, UserError } from "./safe";

/** The id of the record being edited, or null when the form is adding one. */
function existingId(raw: string | undefined): number | null {
  if (!raw) return null;
  const id = Number(raw);
  if (!Number.isInteger(id) || id <= 0) throw new UserError("That record no longer exists.");
  return id;
}

// ── Suppliers ──────────────────────────────────────────────────────────

const supplierSchema = z.object({
  id: z.string().optional(),
  name: f.text(160),
  service: f.text(200),
  criticality: z.enum(SUPPLIER_CRITICALITIES),
  dataShared: f.optionalText(1000),
  owner: f.text(120),
  contact: f.optionalText(200),
  assurance: f.optionalText(500),
  contractEnd: f.optionalDate,
  nextReviewAt: f.optionalDate,
  status: z.enum(SUPPLIER_STATUSES),
  notes: f.optionalText(2000),
});

export const saveSupplier = adminAction("supplier.save", supplierSchema, async ({ id: rawId, ...values }, user) => {
  const db = getDb();
  const now = new Date();
  const id = existingId(rawId);
  if (id) {
    const existing = db.select().from(suppliers).where(eq(suppliers.id, id)).get();
    if (!existing) throw new UserError("That supplier no longer exists.");
    db.update(suppliers).set({ ...values, updatedAt: now }).where(eq(suppliers.id, id)).run();
    audit(user.email, "supplier.updated", values.name, { id });
    return { message: `${values.name} saved.` };
  }
  db.insert(suppliers).values({ ...values, createdAt: now, updatedAt: now }).run();
  audit(user.email, "supplier.created", values.name, { criticality: values.criticality });
  return { redirectTo: "/registers" };
});

export const markSupplierReviewed = adminAction("supplier.review", z.object({ id: f.id }), async ({ id }, user) => {
  const db = getDb();
  const existing = db.select().from(suppliers).where(eq(suppliers.id, id)).get();
  if (!existing) throw new UserError("That supplier no longer exists.");
  const now = new Date();
  const next = nextReviewFrom(now);
  db.update(suppliers).set({ lastReviewedAt: now, nextReviewAt: next, updatedAt: now }).where(eq(suppliers.id, id)).run();
  audit(user.email, "supplier.reviewed", existing.name, { nextReview: formatDate(next) });
  return { message: `Reviewed. Next review ${formatDate(next)}.` };
});

export const deleteSupplier = adminAction("supplier.delete", z.object({ id: f.id }), async ({ id }, user) => {
  const db = getDb();
  const existing = db.select().from(suppliers).where(eq(suppliers.id, id)).get();
  if (!existing) throw new UserError("That supplier no longer exists.");
  db.delete(suppliers).where(eq(suppliers.id, id)).run();
  audit(user.email, "supplier.deleted", existing.name, { service: existing.service });
  return { redirectTo: "/registers" };
});

// ── Policies ───────────────────────────────────────────────────────────

const policySchema = z.object({
  id: z.string().optional(),
  title: f.text(200),
  owner: f.text(120),
  version: f.optionalText(40),
  status: z.enum(POLICY_STATUSES),
  approvedAt: f.optionalDate,
  nextReviewAt: f.optionalDate,
  link: f.optionalText(500),
  notes: f.optionalText(2000),
});

/**
 * A policy's location is either an https link or a path people recognise
 * (a SharePoint library, a drive letter). Anything else with a scheme, such
 * as javascript:, is refused. Only https values are ever rendered as links.
 */
function checkedLink(link: string | null): string | null {
  if (!link) return null;
  // Two or more letters before the colon is a URL scheme; one is a drive letter.
  if (!/^[a-z][a-z0-9+.-]+:/i.test(link)) return link;
  let url: URL;
  try {
    url = new URL(link);
  } catch {
    throw new UserError("The link is not a valid address.");
  }
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new UserError("Use an https link without sign-in details, or a file path people will recognise.");
  }
  return url.toString();
}

export const savePolicy = adminAction("policy.save", policySchema, async ({ id: rawId, ...input }, user) => {
  const db = getDb();
  const now = new Date();
  const id = existingId(rawId);
  const values = {
    ...input,
    link: checkedLink(input.link),
    // Approving without a date means it was approved today.
    approvedAt: input.status === "approved" ? (input.approvedAt ?? now) : input.approvedAt,
  };
  if (id) {
    const existing = db.select().from(policyDocs).where(eq(policyDocs.id, id)).get();
    if (!existing) throw new UserError("That policy no longer exists.");
    db.update(policyDocs).set({ ...values, updatedAt: now }).where(eq(policyDocs.id, id)).run();
    audit(user.email, "policy.updated", values.title, { id, from: existing.status, to: values.status });
    return { message: `${values.title} saved.` };
  }
  db.insert(policyDocs).values({ ...values, createdAt: now, updatedAt: now }).run();
  audit(user.email, "policy.created", values.title, { status: values.status });
  return { redirectTo: "/registers?view=policies" };
});

export const markPolicyReviewed = adminAction("policy.review", z.object({ id: f.id }), async ({ id }, user) => {
  const db = getDb();
  const existing = db.select().from(policyDocs).where(eq(policyDocs.id, id)).get();
  if (!existing) throw new UserError("That policy no longer exists.");
  const now = new Date();
  const next = nextReviewFrom(now);
  db.update(policyDocs).set({ nextReviewAt: next, updatedAt: now }).where(eq(policyDocs.id, id)).run();
  audit(user.email, "policy.reviewed", existing.title, { nextReview: formatDate(next) });
  return { message: `Reviewed. Next review ${formatDate(next)}.` };
});

export const deletePolicy = adminAction("policy.delete", z.object({ id: f.id }), async ({ id }, user) => {
  const db = getDb();
  const existing = db.select().from(policyDocs).where(eq(policyDocs.id, id)).get();
  if (!existing) throw new UserError("That policy no longer exists.");
  db.delete(policyDocs).where(eq(policyDocs.id, id)).run();
  audit(user.email, "policy.deleted", existing.title, { version: existing.version });
  return { redirectTo: "/registers?view=policies" };
});

// ── Expiry dates ───────────────────────────────────────────────────────

const expirySchema = z.object({
  id: z.string().optional(),
  kind: z.enum(EXPIRY_KINDS),
  name: f.text(160),
  host: f.optionalText(253),
  port: f.optionalText(5),
  autoCheck: z.string().optional(),
  expiresAt: f.optionalDate,
  owner: f.optionalText(120),
  notes: f.optionalText(1000),
});

export const saveExpiryWatch = adminAction("expiry.save", expirySchema, async ({ id: rawId, ...input }, user) => {
  const db = getDb();
  const now = new Date();
  const id = existingId(rawId);
  const autoCheck = input.autoCheck === "on";
  if (autoCheck && input.kind !== "certificate") {
    throw new UserError("Only TLS certificates can be checked automatically. Enter the date for this one.");
  }

  // The host is where the server will connect, so it is validated whenever
  // one is given, not only when automatic checking is on.
  let target: { host: string; port: number } | null = null;
  if (autoCheck || input.host) {
    try {
      target = validateCertTarget(input.host, input.port ?? 443);
    } catch (error) {
      throw new UserError(error instanceof CertCheckError ? error.message : "The host is not valid.");
    }
  }
  if (!autoCheck && !input.expiresAt) {
    throw new UserError("Enter the expiry date, or for a certificate tick the box to have it read from the host.");
  }

  const existing = id ? db.select().from(expiryWatches).where(eq(expiryWatches.id, id)).get() : undefined;
  if (id && !existing) throw new UserError("That item no longer exists.");

  const values = {
    kind: input.kind,
    name: input.name,
    host: target?.host ?? null,
    port: target?.port ?? null,
    autoCheck,
    owner: input.owner,
    notes: input.notes,
    // A typed date means "expires at the end of that day". A date read from
    // a certificate is kept until the next check replaces it.
    ...(autoCheck
      ? {}
      : {
          expiresAt: new Date((input.expiresAt as Date).getTime() + DAY_MS - 1),
          issuer: null,
          subject: null,
          lastCheckedAt: null,
          lastError: null,
        }),
  };

  let rowId: number;
  if (existing) {
    rowId = existing.id;
    db.update(expiryWatches).set(values).where(eq(expiryWatches.id, rowId)).run();
    audit(user.email, "expiry.updated", input.name, { id: rowId, host: values.host, port: values.port, autoCheck });
  } else {
    rowId = db
      .insert(expiryWatches)
      .values({ ...values, createdAt: now, createdBy: user.name })
      .returning({ id: expiryWatches.id })
      .get().id;
    audit(user.email, "expiry.created", input.name, { kind: input.kind, host: values.host, port: values.port, autoCheck });
  }

  if (!autoCheck) return existing ? { message: `${input.name} saved.` } : { redirectTo: "/registers?view=expiry" };

  // Read the certificate straight away so the date is there when the page reloads.
  const outcome = await checkAndStore({ id: rowId, host: values.host, port: values.port }, now);
  audit(user.email, "expiry.checked", input.name, { host: values.host, port: values.port, ok: outcome.ok });
  // A new item goes back to the list either way: the list shows the date, or
  // the reason it could not be read. Staying on the form would invite a
  // second submit and a duplicate.
  if (!existing) return { redirectTo: "/registers?view=expiry" };
  if (outcome.ok) {
    return { message: `${input.name} saved. The certificate expires ${formatDate(outcome.reading.expiresAt)}.` };
  }
  // Saved, but the date could not be read: say so instead of looking done.
  revalidatePath("/", "layout");
  throw new UserError(
    `${input.name} was saved, but the certificate could not be read (${outcome.reason}). It will be tried again daily.`,
  );
});

export const checkExpiryNow = adminAction("expiry.check", z.object({ id: f.id }), async ({ id }, user) => {
  const db = getDb();
  const item = db.select().from(expiryWatches).where(eq(expiryWatches.id, id)).get();
  if (!item) throw new UserError("That item no longer exists.");
  if (!item.autoCheck || !item.host) throw new UserError("This item is not set to be checked automatically.");
  const outcome = await checkAndStore(item, new Date());
  audit(user.email, "expiry.checked", item.name, { host: item.host, port: item.port, ok: outcome.ok });
  if (!outcome.ok) {
    // Show the recorded reason on the page as well as in the message.
    revalidatePath("/", "layout");
    throw new UserError(`Could not read the certificate: ${outcome.reason}.`);
  }
  return { message: `Certificate read. It expires ${formatDate(outcome.reading.expiresAt)}.` };
});

export const deleteExpiryWatch = adminAction("expiry.delete", z.object({ id: f.id }), async ({ id }, user) => {
  const db = getDb();
  const existing = db.select().from(expiryWatches).where(eq(expiryWatches.id, id)).get();
  if (!existing) throw new UserError("That item no longer exists.");
  db.delete(expiryWatches).where(eq(expiryWatches.id, id)).run();
  audit(user.email, "expiry.deleted", existing.name, { kind: existing.kind, host: existing.host });
  return { redirectTo: "/registers?view=expiry" };
});
