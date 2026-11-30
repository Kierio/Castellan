import { beforeEach, describe, expect, it, vi } from "vitest";

// Server actions read the session themselves, so the session is replaced
// with a user whose role each test can set. Page queries go through the
// guard, which is replaced as in tests/queries.test.ts.
const session = vi.hoisted(() => ({ role: "Admin" as "Admin" | "Viewer" }));
const testUser = () => ({ id: "t", name: "Test Admin", email: "test@example.com", role: session.role, isDev: true });

vi.mock("@/server/auth/session", () => ({ getSessionUser: async () => testUser() }));
vi.mock("@/server/auth/guard", () => ({ requireUser: async () => testUser(), requireAdmin: async () => testUser() }));
vi.mock("next/cache", () => ({ revalidatePath: () => undefined }));
vi.mock("next/navigation", () => ({
  redirect: (to: string) => {
    throw Object.assign(new Error("redirect"), { redirectTo: to });
  },
}));

import { dayKey } from "@/lib/format";
import type { ActionState, FormAction } from "@/lib/action-state";
import {
  checkExpiryNow,
  deleteExpiryWatch,
  deletePolicy,
  deleteSupplier,
  markPolicyReviewed,
  markSupplierReviewed,
  saveExpiryWatch,
  savePolicy,
  saveSupplier,
} from "@/server/actions/registers";
import {
  getExpiryWatch,
  getRegisterCounts,
  listExpiryWatches,
  listPolicies,
  listSuppliers,
} from "@/server/data/registers";
import { createTestDb, getDb, setDbForTests } from "@/server/db/client";
import { auditLog, expiryWatches, notifications, policyDocs, suppliers } from "@/server/db/schema";
import {
  CertCheckError,
  dispatchExpiryNotifications,
  isBlockedAddress,
  runExpiryChecks,
  validateCertTarget,
} from "@/server/domain/cert-check";
import {
  contractState,
  daysUntil,
  expiryStage,
  expiryState,
  nextReviewFrom,
  registerAttention,
} from "@/server/domain/registers";

const DAY = 86_400_000;
/** yyyy-mm-dd for a day offset from today, as a date input would send it. */
const day = (offset: number) => dayKey(new Date(Date.now() + offset * DAY));

type Outcome = ActionState | { redirectTo: string };

/** Submit a form to a server action, reporting a redirect as a value. */
async function submit(action: FormAction, fields: Record<string, string | number>): Promise<Outcome> {
  const form = new FormData();
  for (const [key, value] of Object.entries(fields)) form.set(key, String(value));
  try {
    return await action(null, form);
  } catch (error) {
    const to = (error as { redirectTo?: string }).redirectTo;
    if (to) return { redirectTo: to };
    throw error;
  }
}

const supplier = (fields: Record<string, string> = {}) => ({
  name: "Kestrel IT Support",
  service: "Managed firewall and helpdesk",
  criticality: "high",
  owner: "IT Manager",
  status: "active",
  ...fields,
});

const audited = () => getDb().select().from(auditLog).all().map((a) => a.action);

beforeEach(() => {
  session.role = "Admin";
  setDbForTests(createTestDb());
});

describe("register actions are for Admins only", () => {
  it("refuses every action for a Viewer and records the attempt", async () => {
    session.role = "Viewer";
    const actions: [string, FormAction, Record<string, string | number>][] = [
      ["supplier.save", saveSupplier, supplier()],
      ["supplier.review", markSupplierReviewed, { id: 1 }],
      ["supplier.delete", deleteSupplier, { id: 1 }],
      ["policy.save", savePolicy, { title: "Acceptable Use", owner: "HR", status: "draft" }],
      ["policy.review", markPolicyReviewed, { id: 1 }],
      ["policy.delete", deletePolicy, { id: 1 }],
      ["expiry.save", saveExpiryWatch, { kind: "domain", name: "example.co.uk", expiresAt: day(90) }],
      ["expiry.check", checkExpiryNow, { id: 1 }],
      ["expiry.delete", deleteExpiryWatch, { id: 1 }],
    ];
    for (const [, action, fields] of actions) {
      expect(await submit(action, fields)).toEqual({ ok: false, message: "You have read-only access." });
    }
    expect(await getRegisterCounts()).toEqual({ suppliers: 0, policies: 0, expiry: 0 });
    const denied = getDb().select().from(auditLog).all();
    expect(denied.map((a) => a.action)).toEqual(actions.map(() => "action.denied"));
    expect(denied.map((a) => a.target)).toEqual(actions.map(([name]) => name));
  });
});

describe("suppliers", () => {
  it("puts overdue reviews and lapsed contracts first, then contracts ending soon", async () => {
    expect(await submit(saveSupplier, supplier({ name: "Fine Ltd", nextReviewAt: day(200), contractEnd: day(400) }))).toEqual({
      redirectTo: "/registers",
    });
    await submit(saveSupplier, supplier({ name: "Ending Soon Ltd", nextReviewAt: day(200), contractEnd: day(20) }));
    await submit(saveSupplier, supplier({ name: "Overdue Ltd", criticality: "medium", nextReviewAt: day(-5) }));
    await submit(saveSupplier, supplier({ name: "Lapsed Ltd", criticality: "critical", contractEnd: day(-3) }));
    await submit(saveSupplier, supplier({ name: "Unscheduled Ltd" }));
    await submit(saveSupplier, supplier({ name: "Old Supplier", status: "ended", nextReviewAt: day(-300), contractEnd: day(-300) }));

    const { rows, attention } = await listSuppliers();
    expect(rows.map((r) => r.name)).toEqual([
      "Lapsed Ltd",
      "Overdue Ltd",
      "Ending Soon Ltd",
      "Unscheduled Ltd",
      "Fine Ltd",
      "Old Supplier",
    ]);
    expect(attention).toBe(3);
    expect(rows[0]).toMatchObject({ contract: "passed", reviewOverdue: false, reviewUnscheduled: true });
    expect(rows[1]).toMatchObject({ reviewOverdue: true, contract: "none" });
    expect(rows[2]).toMatchObject({ contract: "soon" });
    // An ended supplier is not chased, whatever its dates say.
    expect(rows[5]).toMatchObject({ reviewOverdue: false, contract: "none" });
    expect(registerAttention(getDb(), new Date()).suppliersOverdue).toBe(1);
  });

  it("marks a review done for a year, updates, and deletes with an audit trail", async () => {
    await submit(saveSupplier, supplier({ nextReviewAt: day(-10) }));
    const id = getDb().select().from(suppliers).get()?.id as number;

    const reviewed = (await submit(markSupplierReviewed, { id })) as ActionState;
    expect(reviewed?.ok).toBe(true);
    const row = getDb().select().from(suppliers).get();
    expect(row?.lastReviewedAt).toBeInstanceOf(Date);
    expect(row?.nextReviewAt?.getTime()).toBe(nextReviewFrom(row?.lastReviewedAt as Date).getTime());
    expect((await listSuppliers()).attention).toBe(0);

    expect(await submit(saveSupplier, { ...supplier({ name: "Kestrel IT" }), id })).toEqual({ ok: true, message: "Kestrel IT saved." });
    expect(await submit(saveSupplier, { ...supplier(), id: 999 })).toEqual({ ok: false, message: "That supplier no longer exists." });
    expect(await submit(saveSupplier, supplier({ name: "" }))).toMatchObject({ ok: false, message: "Check the form and try again." });

    expect(await submit(deleteSupplier, { id })).toEqual({ redirectTo: "/registers" });
    expect(await getRegisterCounts()).toMatchObject({ suppliers: 0 });
    expect(audited()).toEqual(["supplier.created", "supplier.reviewed", "supplier.updated", "supplier.deleted"]);
  });
});

describe("policies", () => {
  const policy = (fields: Record<string, string> = {}) => ({ title: "Acceptable Use Policy", owner: "HR Director", status: "draft", ...fields });

  it("accepts an https link or a recognisable path, and nothing with another scheme", async () => {
    for (const link of ["javascript:alert(1)", "http://intranet.example/policy", "https://user:pw@intranet.example/p", "data:text/html,x", "https://"]) {
      const result = (await submit(savePolicy, policy({ link }))) as ActionState;
      expect(result?.ok, link).toBe(false);
    }
    expect(await getRegisterCounts()).toMatchObject({ policies: 0 });

    await submit(savePolicy, policy({ title: "A", link: "https://intranet.example/policies/aup.pdf" }));
    await submit(savePolicy, policy({ title: "B", link: "S:\\Policies\\Acceptable Use.docx" }));
    await submit(savePolicy, policy({ title: "C", link: "SharePoint > Policies > Acceptable Use" }));
    const links = getDb().select().from(policyDocs).orderBy(policyDocs.title).all().map((p) => p.link);
    expect(links).toEqual([
      "https://intranet.example/policies/aup.pdf",
      "S:\\Policies\\Acceptable Use.docx",
      "SharePoint > Policies > Acceptable Use",
    ]);
  });

  it("dates an approval today when none is given, and chases only approved policies", async () => {
    await submit(savePolicy, policy({ title: "Approved, overdue", status: "approved", nextReviewAt: day(-20) }));
    await submit(savePolicy, policy({ title: "Approved, current", status: "approved", approvedAt: day(-100), nextReviewAt: day(265) }));
    await submit(savePolicy, policy({ title: "Draft with an old date", status: "draft", nextReviewAt: day(-20) }));
    await submit(savePolicy, policy({ title: "Retired", status: "retired", nextReviewAt: day(-400) }));

    const { rows, attention } = await listPolicies();
    expect(rows.map((r) => r.title)).toEqual(["Approved, overdue", "Draft with an old date", "Approved, current", "Retired"]);
    expect(attention).toBe(1);
    expect(dayKey(rows[0].approvedAt as Date)).toBe(day(0));
    expect(dayKey(rows[2].approvedAt as Date)).toBe(day(-100));
    expect(rows[1].approvedAt).toBeNull();
    expect(registerAttention(getDb(), new Date()).policiesOverdue).toBe(1);

    await submit(markPolicyReviewed, { id: rows[0].id });
    expect((await listPolicies()).attention).toBe(0);
    expect(registerAttention(getDb(), new Date()).policiesOverdue).toBe(0);
    expect(await submit(deletePolicy, { id: rows[3].id })).toEqual({ redirectTo: "/registers?view=policies" });
    expect(audited().slice(-2)).toEqual(["policy.reviewed", "policy.deleted"]);
  });
});

describe("expiry dates", () => {
  it("only accepts a bare host name or IP address and a real port", () => {
    expect(validateCertTarget(" Intranet.Example.co.uk ", "443")).toEqual({ host: "intranet.example.co.uk", port: 443 });
    expect(validateCertTarget("10.20.0.5", 8443)).toEqual({ host: "10.20.0.5", port: 8443 });
    expect(validateCertTarget("::1", 443)).toEqual({ host: "::1", port: 443 });
    for (const host of ["", "https://intranet.example", "intranet.example/login", "user@intranet.example", "intranet example", "intranet.example:443", "-bad.example", "bad_host.example", "a".repeat(64) + ".example", null, 42]) {
      expect(() => validateCertTarget(host, 443), String(host)).toThrow(CertCheckError);
    }
    for (const port of [0, -1, 65536, 1.5, "abc", "", null]) {
      expect(() => validateCertTarget("intranet.example", port), String(port)).toThrow(CertCheckError);
    }
  });

  it("refuses addresses that are never a real server", () => {
    for (const address of ["0.0.0.0", "169.254.169.254", "224.0.0.1", "255.255.255.255", "::", "fe80::1", "ff02::1", "::ffff:169.254.169.254"]) {
      expect(isBlockedAddress(address), address).toBe(true);
    }
    for (const address of ["10.20.0.5", "192.168.1.10", "203.0.113.7", "127.0.0.1", "::1", "2001:db8::1", "fd00::5"]) {
      expect(isBlockedAddress(address), address).toBe(false);
    }
  });

  it("works out how urgent a date is", () => {
    const now = Date.now();
    expect(expiryState(null, now)).toBe("unknown");
    expect(expiryState(now - 1, now)).toBe("expired");
    expect(expiryState(now + 7 * DAY, now)).toBe("urgent");
    expect(expiryState(now + 8 * DAY, now)).toBe("soon");
    expect(expiryState(now + 30 * DAY, now)).toBe("soon");
    expect(expiryState(now + 31 * DAY, now)).toBe("ok");
    // Days are calendar days, so a date reads the same from morning to night.
    const morning = new Date(2026, 10, 30, 8, 0).getTime();
    const evening = new Date(2026, 10, 30, 22, 30).getTime();
    const endOfThe20th = new Date(2026, 11, 20, 23, 59, 59, 999);
    expect([daysUntil(endOfThe20th, morning), daysUntil(endOfThe20th, evening)]).toEqual([20, 20]);
    expect(daysUntil(new Date(2026, 10, 30, 23, 0), morning)).toBe(0);
    expect(daysUntil(new Date(2026, 10, 28, 9, 0), evening)).toBe(-2);
    expect([null, now + 90 * DAY, now + 20 * DAY, now + 3 * DAY, now - DAY].map((d) => expiryStage(d, now))).toEqual([0, 0, 1, 2, 3]);
    expect([null, now - DAY, now + 60 * DAY, now + 61 * DAY].map((d) => contractState(d, now))).toEqual(["none", "passed", "soon", "ok"]);
  });

  it("needs a date for anything typed by hand, and keeps automatic checks for certificates", async () => {
    expect(await submit(saveExpiryWatch, { kind: "domain", name: "example.co.uk" })).toMatchObject({ ok: false });
    expect(await submit(saveExpiryWatch, { kind: "domain", name: "example.co.uk", autoCheck: "on", host: "example.co.uk" })).toMatchObject({
      ok: false,
      message: expect.stringContaining("Only TLS certificates"),
    });
    expect(await submit(saveExpiryWatch, { kind: "certificate", name: "Intranet", autoCheck: "on", host: "https://intranet.example/" })).toMatchObject({
      ok: false,
      message: expect.stringContaining("without https://"),
    });
    expect(await submit(saveExpiryWatch, { kind: "certificate", name: "Intranet", autoCheck: "on", host: "intranet.example", port: "70000" })).toMatchObject({
      ok: false,
      message: expect.stringContaining("port"),
    });
    expect(await getRegisterCounts()).toMatchObject({ expiry: 0 });

    expect(await submit(saveExpiryWatch, { kind: "domain", name: "example.co.uk", expiresAt: day(20), owner: "IT Manager" })).toEqual({
      redirectTo: "/registers?view=expiry",
    });
    const row = getDb().select().from(expiryWatches).get();
    // "Expires on the 20th" includes the 20th.
    expect(dayKey(row?.expiresAt as Date)).toBe(day(20));
    expect(row?.expiresAt?.getHours()).toBe(23);
    expect(row).toMatchObject({ autoCheck: false, host: null, port: null, createdBy: "Test Admin" });
  });

  it("orders the list by urgency and reports what needs attention", async () => {
    await submit(saveExpiryWatch, { kind: "other", name: "Backup licence", expiresAt: day(200) });
    await submit(saveExpiryWatch, { kind: "domain", name: "example.co.uk", expiresAt: day(20) });
    await submit(saveExpiryWatch, { kind: "certificate", name: "VPN portal", expiresAt: day(4) });
    await submit(saveExpiryWatch, { kind: "certificate", name: "Old intranet", expiresAt: day(-3) });

    const { rows, attention } = await listExpiryWatches();
    expect(rows.map((r) => [r.name, r.state])).toEqual([
      ["Old intranet", "expired"],
      ["VPN portal", "urgent"],
      ["example.co.uk", "soon"],
      ["Backup licence", "ok"],
    ]);
    expect(attention).toBe(3);
    expect(rows[0].daysLeft).toBeLessThan(0);

    const summary = registerAttention(getDb(), new Date());
    expect(summary.expired.map((e) => e.name)).toEqual(["Old intranet"]);
    expect(summary.expiringSoon.map((e) => [e.name, e.kind])).toEqual([
      ["VPN portal", "certificate"],
      ["example.co.uk", "domain"],
    ]);
    expect(summary.expiringSoon[0].expiresAt).toBeInstanceOf(Date);
  });

  it("warns once at 30 days, 7 days and expiry, and starts over after a renewal", async () => {
    await submit(saveExpiryWatch, { kind: "domain", name: "example.co.uk", expiresAt: day(20), owner: "IT Manager" });
    await submit(saveExpiryWatch, { kind: "other", name: "Backup licence", expiresAt: day(200) });
    const id = (getDb().select().from(expiryWatches).all().find((w) => w.name === "example.co.uk") as { id: number }).id;
    const sent = () => getDb().select().from(notifications).all();
    const now = new Date();

    expect(await dispatchExpiryNotifications(now)).toEqual({ sent: 1 });
    expect(await dispatchExpiryNotifications(now)).toEqual({ sent: 0 });
    expect(sent()).toHaveLength(1);
    expect(sent()[0]).toMatchObject({ kind: "expiry", url: "/registers?view=expiry", delivered: false });
    expect(sent()[0].title).toMatch(/^Expires in \d+ days: example\.co\.uk$/);
    expect(sent()[0].body).toContain("Owner: IT Manager");

    expect(await dispatchExpiryNotifications(new Date(now.getTime() + 15 * DAY))).toEqual({ sent: 1 });
    expect(await dispatchExpiryNotifications(new Date(now.getTime() + 30 * DAY))).toEqual({ sent: 1 });
    expect(await dispatchExpiryNotifications(new Date(now.getTime() + 40 * DAY))).toEqual({ sent: 0 });
    expect(sent().map((n) => n.title.split(":")[0])).toEqual(["Expires in 20 days", "Expires in 5 days", "Expired"]);
    expect((await getExpiryWatch(id))?.notifiedStage).toBe(3);

    // Renewed for a year: no message, and the warnings are armed again.
    await submit(saveExpiryWatch, { id, kind: "domain", name: "example.co.uk", expiresAt: day(400) });
    expect(await dispatchExpiryNotifications(now)).toEqual({ sent: 0 });
    expect((await getExpiryWatch(id))?.notifiedStage).toBe(0);
    expect(sent()).toHaveLength(3);
  });

  it("rolls a large batch of warnings into one summary", async () => {
    for (let i = 1; i <= 8; i++) await submit(saveExpiryWatch, { kind: "other", name: `Licence ${i}`, expiresAt: day(i) });
    expect(await dispatchExpiryNotifications(new Date())).toEqual({ sent: 8 });
    const titles = getDb().select().from(notifications).all().map((n) => n.title);
    expect(titles).toHaveLength(6);
    expect(titles[5]).toBe("3 more expiry dates need attention");
    expect(await dispatchExpiryNotifications(new Date())).toEqual({ sent: 0 });
  });

  it("re-reads certificates daily, keeping the last known date when a read fails", async () => {
    const db = getDb();
    const now = new Date();
    const base = { kind: "certificate" as const, autoCheck: true, port: 443, createdAt: now, createdBy: "Test Admin" };
    const known = new Date(now.getTime() + 50 * DAY);
    db.insert(expiryWatches)
      .values([
        { ...base, name: "Never read", host: "new.example" },
        { ...base, name: "Read yesterday", host: "stale.example", expiresAt: known, lastCheckedAt: new Date(now.getTime() - 21 * 3_600_000) },
        { ...base, name: "Read this morning", host: "fresh.example", expiresAt: known, lastCheckedAt: new Date(now.getTime() - 3 * 3_600_000) },
        { ...base, name: "Unreachable", host: "down.example", expiresAt: known },
        { ...base, name: "Typed by hand", autoCheck: false, host: "manual.example", expiresAt: known },
      ])
      .run();

    const asked: string[] = [];
    const renewed = new Date(now.getTime() + 300 * DAY);
    const result = await runExpiryChecks(now, async (host, port) => {
      asked.push(`${host}:${port}`);
      if (host === "down.example") throw new CertCheckError("timed out");
      return { expiresAt: renewed, issuer: "Example CA", subject: host };
    });

    expect(result).toEqual({ checked: 3, failed: 1 });
    expect(asked.sort()).toEqual(["down.example:443", "new.example:443", "stale.example:443"]);
    const rows = Object.fromEntries(db.select().from(expiryWatches).all().map((w) => [w.name, w]));
    expect(rows["Never read"]).toMatchObject({ expiresAt: renewed, issuer: "Example CA", subject: "new.example", lastError: null });
    expect(rows["Read yesterday"].expiresAt).toEqual(renewed);
    expect(rows["Read this morning"].expiresAt).toEqual(known);
    expect(rows["Unreachable"]).toMatchObject({ expiresAt: known, lastError: "timed out" });
    expect(rows["Unreachable"].lastCheckedAt).toEqual(now);
    // Nothing is due again straight away.
    expect(await runExpiryChecks(now, async () => ({ expiresAt: renewed, issuer: null, subject: null }))).toEqual({ checked: 0, failed: 0 });
  });

  it("saves an automatic check it cannot complete, says why, and audits the attempt", async () => {
    // 0.0.0.0 is refused before any connection is made, so this needs no network.
    expect(await submit(saveExpiryWatch, { kind: "certificate", name: "Nowhere", autoCheck: "on", host: "0.0.0.0" })).toEqual({
      redirectTo: "/registers?view=expiry",
    });
    const row = getDb().select().from(expiryWatches).get();
    expect(row).toMatchObject({ autoCheck: true, host: "0.0.0.0", port: 443, expiresAt: null, lastError: "that address cannot be checked" });
    expect((await listExpiryWatches()).rows[0]).toMatchObject({ state: "unknown", daysLeft: null });

    expect(await submit(checkExpiryNow, { id: row?.id as number })).toEqual({
      ok: false,
      message: "Could not read the certificate: that address cannot be checked.",
    });
    expect(await submit(saveExpiryWatch, { id: row?.id as number, kind: "certificate", name: "Nowhere", autoCheck: "on", host: "169.254.169.254", port: "8443" })).toMatchObject({
      ok: false,
      message: expect.stringContaining("was saved, but the certificate could not be read"),
    });
    expect(getDb().select().from(expiryWatches).get()).toMatchObject({ host: "169.254.169.254", port: 8443 });

    // Switching to a typed date clears what the failed reads left behind.
    expect(await submit(saveExpiryWatch, { id: row?.id as number, kind: "certificate", name: "Nowhere", expiresAt: day(90) })).toMatchObject({ ok: true });
    expect(getDb().select().from(expiryWatches).get()).toMatchObject({ autoCheck: false, host: null, lastError: null, lastCheckedAt: null });
    expect(await submit(checkExpiryNow, { id: row?.id as number })).toMatchObject({ ok: false });

    expect(await submit(deleteExpiryWatch, { id: row?.id as number })).toEqual({ redirectTo: "/registers?view=expiry" });
    expect(audited()).toEqual([
      "expiry.created",
      "expiry.checked",
      "expiry.checked",
      "expiry.updated",
      "expiry.checked",
      "expiry.updated",
      "expiry.deleted",
    ]);
  });
});
