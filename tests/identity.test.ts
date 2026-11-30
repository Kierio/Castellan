import { beforeAll, describe, expect, it, vi } from "vitest";

// The session check is replaced with a fixed user; tests/guards.test.ts
// covers that the queries call it.
vi.mock("@/server/auth/guard", () => {
  const user = { id: "t", name: "Test Admin", email: "test@example.com", role: "Admin", isDev: true };
  return { requireUser: async () => user, requireAdmin: async () => user };
});

import { sql } from "drizzle-orm";
import {
  applyEntra,
  entra,
  lastSignInOf,
  mapAppCredentials,
  mapGuests,
  mapStaleUsers,
  privilegedPrincipals,
  type AppRegistration,
  type DirectoryUser,
} from "@/server/connectors/entra";
import { getIdentity } from "@/server/data/identity";
import { createTestDb, setDbForTests } from "@/server/db/client";
import { postureItems } from "@/server/db/schema";
import { getDb } from "@/server/db/client";
import { getSetting } from "@/server/settings";

const NOW = new Date("2026-11-30T10:00:00Z");
const DAY = 86_400_000;
const ago = (days: number) => new Date(NOW.getTime() - days * DAY).toISOString();

const member = (id: string, lastSignInDays: number | null, extra: Partial<DirectoryUser> = {}): DirectoryUser => ({
  id,
  displayName: `User ${id}`,
  userPrincipalName: `${id}@example.com`,
  accountEnabled: true,
  userType: "Member",
  createdDateTime: ago(500),
  signInActivity: lastSignInDays == null ? null : { lastSignInDateTime: ago(lastSignInDays) },
  ...extra,
});

describe("inactive accounts", () => {
  it("reports enabled members with no sign-in for 90 days", () => {
    const items = mapStaleUsers(
      [member("active", 10), member("edge-89", 89), member("edge-90", 90), member("quiet", 132)],
      new Set(),
      NOW,
    );
    expect(items.map((i) => i.externalId)).toEqual(["edge-90", "quiet"]);
    expect(items[1]).toMatchObject({
      kind: "stale_user",
      severity: 2,
      resource: "quiet@example.com",
      detail: { daysInactive: 132, privileged: false, lastSignIn: NOW.getTime() - 132 * DAY },
    });
  });

  it("reports accounts never used a month after creation, and gives new accounts time", () => {
    const items = mapStaleUsers(
      [
        member("never-old", null, { createdDateTime: ago(64) }),
        member("never-30", null, { createdDateTime: ago(30) }),
        member("never-new", null, { createdDateTime: ago(12) }),
        member("year-one", null, { signInActivity: { lastSignInDateTime: "0001-01-01T00:00:00Z" }, createdDateTime: ago(64) }),
        member("no-dates", null, { createdDateTime: undefined }),
      ],
      new Set(),
      NOW,
    );
    expect(items.map((i) => i.externalId)).toEqual(["never-old", "year-one"]);
    expect(items[0].detail).toEqual({ lastSignIn: null, daysInactive: null, created: NOW.getTime() - 64 * DAY, privileged: false });
  });

  it("leaves out disabled accounts and guests, and counts background sign-ins as activity", () => {
    const items = mapStaleUsers(
      [
        member("disabled", 200, { accountEnabled: false }),
        member("guest", 200, { userType: "Guest" }),
        member("background", 200, {
          signInActivity: { lastSignInDateTime: ago(200), lastNonInteractiveSignInDateTime: ago(2) },
        }),
      ],
      new Set(),
      NOW,
    );
    expect(items).toEqual([]);
    expect(lastSignInOf(member("x", 200, { signInActivity: { lastSuccessfulSignInDateTime: ago(1) } }))).toBe(
      NOW.getTime() - DAY,
    );
  });

  it("raises accounts that hold a directory role, matched by id or by UPN in any case", () => {
    const privileged = privilegedPrincipals([
      { id: "ra-1", principalId: "by-id" },
      { id: "ra-2", principal: { userPrincipalName: "By-Upn@Example.com" } },
    ]);
    const items = mapStaleUsers([member("by-id", 120), member("by-upn", 120), member("plain", 120)], privileged, NOW);
    expect(items.map((i) => [i.externalId, i.severity, i.detail?.privileged])).toEqual([
      ["by-id", 3, true],
      ["by-upn", 3, true],
      ["plain", 2, false],
    ]);
  });
});

describe("guests", () => {
  it("lists every guest, raising the inactive ones, and shows their address in place of the UPN", () => {
    const guest = (id: string, last: number | null, created: number, extra: Partial<DirectoryUser> = {}) =>
      member(id, last, {
        userType: "Guest",
        mail: `${id}@partner.example`,
        userPrincipalName: `${id}_partner.example#EXT#@tenant.onmicrosoft.com`,
        createdDateTime: ago(created),
        externalUserState: "Accepted",
        ...extra,
      });
    const items = mapGuests(
      [
        guest("active", 3, 200),
        guest("quiet", 143, 400),
        guest("pending-old", null, 200, { externalUserState: "PendingAcceptance" }),
        guest("pending-new", null, 10, { externalUserState: "PendingAcceptance" }),
        guest("no-mail", 1, 50, { mail: null }),
        member("member", 300),
      ],
      NOW,
    );
    expect(items.map((i) => [i.externalId, i.severity])).toEqual([
      ["active", 1],
      ["quiet", 2],
      ["pending-old", 2],
      ["pending-new", 1],
      ["no-mail", 1],
    ]);
    expect(items[1]).toMatchObject({
      kind: "guest_user",
      resource: "quiet@partner.example",
      detail: { daysInactive: 143, state: "Accepted" },
    });
    expect(items[2].detail).toMatchObject({ lastSignIn: null, daysInactive: null, state: "PendingAcceptance" });
    expect(items[4].resource).toBe("no-mail_partner.example#EXT#@tenant.onmicrosoft.com");
  });
});

describe("app secrets and certificates", () => {
  const inDays = (days: number) => new Date(NOW.getTime() + days * DAY).toISOString();
  const app: AppRegistration = {
    id: "app-1",
    appId: "11111111-0000-4000-8000-000000000001",
    displayName: "Payroll Sync",
    passwordCredentials: [
      { keyId: "k-expired", hint: "x7Q", endDateTime: inDays(-12) },
      { keyId: "k-year", hint: "abc", endDateTime: inDays(-365) },
      { keyId: "k-old", hint: "old", endDateTime: inDays(-366) },
      { keyId: "k-30", hint: "thi", endDateTime: inDays(30) },
      { keyId: "k-31", hint: "far", endDateTime: inDays(31) },
      { hint: "nok", endDateTime: inDays(3) },
      { keyId: "k-nodate" },
    ],
    keyCredentials: [{ keyId: "c-6", displayName: "CN=payroll", endDateTime: inDays(6) }],
  };

  it("reports what expires within 30 days or expired in the last year", () => {
    const items = mapAppCredentials([app, { appId: "no-id" }], NOW);
    expect(items.map((i) => [i.detail?.keyId, i.detail?.daysLeft, i.severity])).toEqual([
      ["k-expired", -12, 3],
      ["k-year", -365, 3],
      ["k-30", 30, 2],
      ["c-6", 6, 3],
    ]);
    expect(items[0]).toMatchObject({
      kind: "app_credential",
      externalId: "app-1:k-expired",
      title: "Payroll Sync",
      resource: "11111111-0000-4000-8000-000000000001",
    });
  });

  it("keeps only the key ID, the dates and the short hint", () => {
    const [secret, , , certificate] = mapAppCredentials([app], NOW);
    expect(Object.keys(secret.detail ?? {}).sort()).toEqual(["credentialType", "daysLeft", "expiresAt", "hint", "keyId"]);
    expect(secret.detail).toMatchObject({ credentialType: "secret", hint: "x7Q" });
    expect(certificate.detail).toMatchObject({ credentialType: "certificate", hint: null });
  });
});

describe("Entra sync with the hygiene checks", () => {
  const syncedAt = new Date();

  beforeAll(async () => {
    setDbForTests(createTestDb());
    await entra.sync?.("demo", { now: syncedAt, cursor: {} });
  });

  it("fills the identity page from demo data without disturbing the existing sections", async () => {
    const identity = await getIdentity();
    expect(identity.mfaGaps).toHaveLength(9);
    expect(identity.riskyUsers).toHaveLength(3);
    expect(identity.roles.length).toBeGreaterThan(5);

    expect(identity.staleUsers).toHaveLength(5);
    expect(identity.staleUsers.filter((u) => u.detail.privileged)).toHaveLength(1);
    expect(identity.staleUsers[0].detail).toMatchObject({ privileged: true, daysInactive: 132 });
    expect(identity.staleUsers[identity.staleUsers.length - 1].detail.lastSignIn).toBeNull();

    expect(identity.guests).toHaveLength(4);
    expect(identity.guests.filter((g) => g.severity >= 2)).toHaveLength(2);
    expect(identity.guests[0].severity).toBe(2);
    expect(identity.guests.every((g) => g.resource?.endsWith(".example"))).toBe(true);

    expect(identity.appCredentials.map((c) => [c.title, c.detail.credentialType, c.detail.daysLeft])).toEqual([
      ["HR Sync Service", "secret", -12],
      ["Intranet SSO", "certificate", 6],
      ["Backup Reporting", "secret", 21],
    ]);
  });

  it("records the reading and the daily figures", () => {
    expect(getSetting<Record<string, unknown> | null>("reading.identity", null)).toMatchObject({
      users: 100,
      mfaRegistered: 91,
      riskLicensed: true,
      staleUsers: 5,
      guests: 4,
      guestsInactive: 2,
      appCredsExpiring: 3,
      signInDataAvailable: true,
      appDataAvailable: true,
    });
    const metrics = getDb().all<{ key: string; value: number }>(
      sql`SELECT key, value FROM metric_snapshot WHERE key IN ('identity.stale_users', 'identity.guests', 'identity.app_creds_expiring') ORDER BY key`,
    );
    expect(metrics).toEqual([
      { key: "identity.app_creds_expiring", value: 3 },
      { key: "identity.guests", value: 4 },
      { key: "identity.stale_users", value: 5 },
    ]);
  });

  it("clears a section it can no longer read instead of showing old findings", async () => {
    const summary = applyEntra(
      { riskyUsers: null, registrations: [], assignments: [], roles: [], directoryUsers: null, applications: null },
      new Date(syncedAt.getTime() + 60_000),
    );
    expect(summary).toMatchObject({
      riskyUsers: "not licensed",
      staleUsers: "not available",
      guests: "not available",
      appCredentials: "not available",
    });
    const kinds = getDb().select({ kind: postureItems.kind }).from(postureItems).all().map((r) => r.kind);
    expect(kinds.filter((k) => ["stale_user", "guest_user", "app_credential"].includes(k))).toEqual([]);
    expect(getSetting<Record<string, unknown> | null>("reading.identity", null)).toMatchObject({
      signInDataAvailable: false,
      appDataAvailable: false,
      staleUsers: 0,
    });
    const identity = await getIdentity();
    expect(identity.staleUsers).toEqual([]);
    expect(identity.appCredentials).toEqual([]);
  });
});
