import "server-only";
import { like } from "drizzle-orm";
import { isConnectorAppConfigured } from "@/server/auth/msal";
import { getDb } from "@/server/db/client";
import { metricSnapshots } from "@/server/db/schema";
import { severityFromWord } from "@/lib/severity";
import { closeMissingAlerts, purgeAlerts, upsertAlerts, type AlertInput } from "../alerts";
import {
  DEMO_DISABLED_USER_INDEX,
  DEMO_STALE_USERS,
  daysAgo,
  demoApps,
  demoGuests,
  demoUsers,
  hashSeed,
  rng,
} from "../demo/org";
import { graphGet, graphGetAll } from "../microsoft/graph";
import { purgePosture, recordMetric, recordReading, replacePostureItems, type PostureInput } from "../posture";
import { ConnectorError, type Connector, type SyncSummary } from "../types";

const LABEL = "Entra ID";

export type RiskyUser = {
  id?: string;
  userPrincipalName?: string;
  userDisplayName?: string;
  riskLevel?: string;
  riskState?: string;
  riskLastUpdatedDateTime?: string;
};

export type RegistrationDetail = {
  id?: string;
  userPrincipalName?: string;
  userDisplayName?: string;
  userType?: string;
  isAdmin?: boolean;
  isMfaRegistered?: boolean;
  isMfaCapable?: boolean;
  methodsRegistered?: string[];
};

export type RoleAssignment = {
  id?: string;
  roleDefinitionId?: string;
  principalId?: string;
  principal?: {
    "@odata.type"?: string;
    displayName?: string;
    userPrincipalName?: string;
    appId?: string;
  };
};

export type RoleDefinition = { id?: string; displayName?: string };

export type DirectoryUser = {
  id?: string;
  displayName?: string;
  userPrincipalName?: string;
  mail?: string | null;
  accountEnabled?: boolean;
  /** "Member" or "Guest". */
  userType?: string;
  createdDateTime?: string;
  externalUserState?: string | null;
  signInActivity?: {
    lastSignInDateTime?: string | null;
    lastNonInteractiveSignInDateTime?: string | null;
    lastSuccessfulSignInDateTime?: string | null;
  } | null;
};

type AppCredential = { keyId?: string; displayName?: string | null; hint?: string | null; endDateTime?: string };

export type AppRegistration = {
  id?: string;
  appId?: string;
  displayName?: string;
  /** Client secrets. Graph returns the hint and dates, never the secret. */
  passwordCredentials?: AppCredential[];
  /** Certificates. */
  keyCredentials?: AppCredential[];
};

export type EntraPayload = {
  /** Null when the tenant is not licensed for Identity Protection (Entra ID P2). */
  riskyUsers: RiskyUser[] | null;
  registrations: RegistrationDetail[];
  assignments: RoleAssignment[];
  roles: RoleDefinition[];
  /** Null when sign-in activity cannot be read (User.Read.All missing, or no Entra ID P1). */
  directoryUsers: DirectoryUser[] | null;
  /** Null when app registrations cannot be read (Application.Read.All missing). */
  applications: AppRegistration[] | null;
};

const DAY = 86_400_000;
/** An enabled account with no sign-in for this long is reported as inactive. */
export const STALE_AFTER_DAYS = 90;
/** A new account never used after this long is reported as inactive. */
export const UNUSED_AFTER_DAYS = 30;
/** App secrets and certificates are reported this many days before they expire … */
export const CREDENTIAL_SOON_DAYS = 30;
/** … and for this long afterwards, after which they are treated as abandoned. */
export const CREDENTIAL_KEEP_EXPIRED_DAYS = 365;

const USERS_PATH =
  "/users?$select=id,displayName,userPrincipalName,mail,accountEnabled,userType,createdDateTime,signInActivity,externalUserState";
const APPS_PATH = "/applications?$select=id,appId,displayName,passwordCredentials,keyCredentials";

const HIGH_PRIVILEGE = new Set([
  "Global Administrator",
  "Privileged Role Administrator",
  "Privileged Authentication Administrator",
  "Security Administrator",
  "Conditional Access Administrator",
  "Application Administrator",
  "Cloud Application Administrator",
  "Exchange Administrator",
  "User Administrator",
]);

/**
 * Run an optional read. HTTP 403 means the permission or the licence behind
 * it is missing: that section is reported as not available and the rest of
 * the sync carries on. Anything else is a real failure.
 */
async function optional<T>(read: () => Promise<T>): Promise<T | null> {
  try {
    return await read();
  } catch (error) {
    if (error instanceof ConnectorError && error.status === 403) return null;
    throw error;
  }
}

async function fetchLive(): Promise<EntraPayload> {
  // Needs Entra ID P2.
  const riskyUsers = await optional(() =>
    graphGetAll<RiskyUser>(
      LABEL,
      "/identityProtection/riskyUsers?$filter=riskState eq 'atRisk' or riskState eq 'confirmedCompromised'&$top=200",
      1000,
    ),
  );
  // Needs User.Read.All, and Entra ID P1 for signInActivity. Graph caps the
  // page size at 120 when signInActivity is selected.
  const directoryUsers = await optional(() => graphGetAll<DirectoryUser>(LABEL, `${USERS_PATH}&$top=120`, 20_000));
  // Needs Application.Read.All.
  const applications = await optional(() => graphGetAll<AppRegistration>(LABEL, `${APPS_PATH}&$top=500`, 5000));
  return {
    riskyUsers,
    directoryUsers,
    applications,
    registrations: await graphGetAll<RegistrationDetail>(
      LABEL,
      "/reports/authenticationMethods/userRegistrationDetails?$top=500",
      20_000,
    ),
    assignments: await graphGetAll<RoleAssignment>(
      LABEL,
      "/roleManagement/directory/roleAssignments?$expand=principal&$top=500",
      5000,
    ),
    roles: await graphGetAll<RoleDefinition>(
      LABEL,
      "/roleManagement/directory/roleDefinitions?$select=id,displayName",
      1000,
    ),
  };
}

export function mapMfaGaps(registrations: RegistrationDetail[]): PostureInput[] {
  return registrations
    .filter((r) => r.id && r.userType !== "guest" && r.isMfaRegistered === false)
    .map((r) => ({
      kind: "mfa_gap",
      externalId: r.id as string,
      title: r.userDisplayName ?? r.userPrincipalName ?? (r.id as string),
      severity: r.isAdmin ? 4 : 2,
      resource: r.userPrincipalName ?? null,
      detail: { isAdmin: Boolean(r.isAdmin), methods: r.methodsRegistered ?? [] },
    }));
}

export function mapPrivilegedRoles(assignments: RoleAssignment[], roles: RoleDefinition[]): PostureInput[] {
  const names = new Map(roles.map((r) => [r.id, r.displayName ?? "Unknown role"]));
  return assignments
    .filter((a) => a.id)
    .map((a) => {
      const role = names.get(a.roleDefinitionId) ?? "Unknown role";
      const kind = (a.principal?.["@odata.type"] ?? "").replace("#microsoft.graph.", "") || "principal";
      return {
        kind: "privileged_role",
        externalId: a.id as string,
        title: a.principal?.displayName ?? "Unknown principal",
        severity: role === "Global Administrator" ? 3 : HIGH_PRIVILEGE.has(role) ? 2 : 1,
        resource: a.principal?.userPrincipalName ?? a.principal?.appId ?? null,
        detail: { role, principalType: kind },
      };
    });
}

const isGuest = (u: DirectoryUser) => (u.userType ?? "").toLowerCase() === "guest";

function timeOf(value: string | null | undefined): number | null {
  if (!value) return null;
  const t = new Date(value).getTime();
  // Graph reports "never" as year 1 on some properties.
  return Number.isNaN(t) || t < Date.UTC(2000, 0, 1) ? null : t;
}

/** Most recent sign-in of any kind, interactive or not. Null when the account has never signed in. */
export function lastSignInOf(user: DirectoryUser): number | null {
  const s = user.signInActivity;
  const times = [s?.lastSignInDateTime, s?.lastNonInteractiveSignInDateTime, s?.lastSuccessfulSignInDateTime]
    .map(timeOf)
    .filter((t): t is number => t != null);
  return times.length ? Math.max(...times) : null;
}

const wholeDays = (from: number, to: number) => Math.floor((to - from) / DAY);

/** IDs and lower-cased UPNs of everyone holding a directory role. */
export function privilegedPrincipals(assignments: RoleAssignment[]): Set<string> {
  const keys = new Set<string>();
  for (const a of assignments) {
    if (a.principalId) keys.add(a.principalId);
    if (a.principal?.userPrincipalName) keys.add(a.principal.userPrincipalName.toLowerCase());
  }
  return keys;
}

/**
 * Enabled member accounts nobody is using: no sign-in for 90 days, or never
 * signed in a month after creation. Without an HR feed this is the best
 * available sign of a leaver whose account was not disabled.
 */
export function mapStaleUsers(users: DirectoryUser[], privileged: Set<string>, now: Date): PostureInput[] {
  const t = now.getTime();
  const items: PostureInput[] = [];
  for (const u of users) {
    if (!u.id || isGuest(u) || u.accountEnabled === false) continue;
    const lastSignIn = lastSignInOf(u);
    const created = timeOf(u.createdDateTime);
    const stale =
      lastSignIn != null
        ? wholeDays(lastSignIn, t) >= STALE_AFTER_DAYS
        : created != null && wholeDays(created, t) > UNUSED_AFTER_DAYS;
    if (!stale) continue;
    const isPrivileged =
      privileged.has(u.id) || (u.userPrincipalName ? privileged.has(u.userPrincipalName.toLowerCase()) : false);
    items.push({
      kind: "stale_user",
      externalId: u.id,
      title: u.displayName ?? u.userPrincipalName ?? u.id,
      severity: isPrivileged ? 3 : 2,
      resource: u.userPrincipalName ?? null,
      detail: {
        lastSignIn,
        daysInactive: lastSignIn != null ? wholeDays(lastSignIn, t) : null,
        // 0 when Graph gives no creation date.
        created: created ?? 0,
        privileged: isPrivileged,
      },
    });
  }
  return items;
}

/** True when a guest has not signed in for 90 days, or never has in that time. */
function guestInactive(lastSignIn: number | null, created: number | null, t: number): boolean {
  if (lastSignIn != null) return wholeDays(lastSignIn, t) >= STALE_AFTER_DAYS;
  return created != null && wholeDays(created, t) >= STALE_AFTER_DAYS;
}

/** Every guest account, with inactive ones raised in severity. */
export function mapGuests(users: DirectoryUser[], now: Date): PostureInput[] {
  const t = now.getTime();
  return users
    .filter((u) => u.id && isGuest(u))
    .map((u) => {
      const lastSignIn = lastSignInOf(u);
      const created = timeOf(u.createdDateTime);
      return {
        kind: "guest_user",
        externalId: u.id as string,
        title: u.displayName ?? u.mail ?? u.userPrincipalName ?? (u.id as string),
        severity: guestInactive(lastSignIn, created, t) ? 2 : 1,
        // A guest's UPN is a mangled form of their address, so prefer the address.
        resource: u.mail ?? u.userPrincipalName ?? null,
        detail: {
          lastSignIn,
          daysInactive: lastSignIn != null ? wholeDays(lastSignIn, t) : null,
          created: created ?? 0,
          state: u.externalUserState ?? null,
        },
      };
    });
}

/**
 * App secrets and certificates that expire within 30 days or expired in the
 * last year. Only the key ID and Graph's short hint are kept, never a secret.
 */
export function mapAppCredentials(apps: AppRegistration[], now: Date): PostureInput[] {
  const t = now.getTime();
  const items: PostureInput[] = [];
  for (const app of apps) {
    if (!app.id) continue;
    const all: [AppCredential, "secret" | "certificate"][] = [
      ...(app.passwordCredentials ?? []).map((c): [AppCredential, "secret"] => [c, "secret"]),
      ...(app.keyCredentials ?? []).map((c): [AppCredential, "certificate"] => [c, "certificate"]),
    ];
    for (const [credential, credentialType] of all) {
      const expiresAt = timeOf(credential.endDateTime);
      if (expiresAt == null || !credential.keyId) continue;
      const daysLeft = Math.ceil((expiresAt - t) / DAY);
      if (daysLeft > CREDENTIAL_SOON_DAYS || daysLeft < -CREDENTIAL_KEEP_EXPIRED_DAYS) continue;
      items.push({
        kind: "app_credential",
        externalId: `${app.id}:${credential.keyId}`,
        title: app.displayName ?? app.appId ?? app.id,
        severity: daysLeft <= 7 ? 3 : 2,
        resource: app.appId ?? null,
        detail: {
          credentialType,
          expiresAt,
          daysLeft,
          keyId: credential.keyId,
          hint: credentialType === "secret" ? (credential.hint ?? null) : null,
        },
      });
    }
  }
  return items;
}

export function applyEntra(payload: EntraPayload, now: Date): SyncSummary {
  const db = getDb();
  return db.transaction((tx) => {
    const members = payload.registrations.filter((r) => r.userType !== "guest");
    const gaps = mapMfaGaps(payload.registrations);
    replacePostureItems(tx, "entra", "mfa_gap", gaps, now);
    const privileged = mapPrivilegedRoles(payload.assignments, payload.roles);
    replacePostureItems(tx, "entra", "privileged_role", privileged, now);

    // When a section cannot be read, its old items are cleared: the app must
    // not go on showing findings it can no longer vouch for.
    const stale = payload.directoryUsers
      ? mapStaleUsers(payload.directoryUsers, privilegedPrincipals(payload.assignments), now)
      : [];
    const guests = payload.directoryUsers ? mapGuests(payload.directoryUsers, now) : [];
    const guestsInactive = guests.filter((g) => g.severity >= 2).length;
    const appCredentials = payload.applications ? mapAppCredentials(payload.applications, now) : [];
    replacePostureItems(tx, "entra", "stale_user", stale, now);
    replacePostureItems(tx, "entra", "guest_user", guests, now);
    replacePostureItems(tx, "entra", "app_credential", appCredentials, now);
    if (payload.directoryUsers) {
      recordMetric(tx, "identity.stale_users", stale.length, now);
      recordMetric(tx, "identity.guests", guests.length, now);
    }
    if (payload.applications) recordMetric(tx, "identity.app_creds_expiring", appCredentials.length, now);

    const registered = members.length - gaps.length;
    if (members.length > 0) {
      recordMetric(tx, "identity.mfa_pct", (registered / members.length) * 100, now);
    }
    recordMetric(tx, "identity.mfa_gap", gaps.length, now);
    recordReading("identity", {
      users: members.length,
      mfaRegistered: registered,
      globalAdmins: privileged.filter((p) => p.detail?.role === "Global Administrator").length,
      riskLicensed: payload.riskyUsers !== null,
      staleUsers: stale.length,
      guests: guests.length,
      guestsInactive,
      appCredsExpiring: appCredentials.length,
      signInDataAvailable: payload.directoryUsers !== null,
      appDataAvailable: payload.applications !== null,
      at: now.getTime(),
    });

    let risky: number | string = "not licensed";
    if (payload.riskyUsers) {
      const alerts: AlertInput[] = payload.riskyUsers
        .filter((u) => u.id)
        .map((u) => {
          const when = new Date(u.riskLastUpdatedDateTime ?? "");
          const at = Number.isNaN(when.getTime()) ? now : when;
          return {
            externalId: u.id as string,
            kind: "risky_user",
            title: `Risky user: ${u.userDisplayName ?? u.userPrincipalName ?? u.id}`,
            severity: severityFromWord(u.riskLevel),
            category: "Identity",
            entity: u.userPrincipalName ?? null,
            sourceStatus: u.riskState ?? null,
            url: `https://entra.microsoft.com/#view/Microsoft_AAD_IAM/RiskyUsersBlade`,
            firstSeen: at,
            lastUpdated: at,
          };
        });
      upsertAlerts(tx, "entra", alerts, now);
      closeMissingAlerts(tx, "entra", alerts.map((a) => a.externalId), now);
      recordMetric(tx, "identity.risky_users", alerts.length, now);
      risky = alerts.length;
    }
    return {
      users: members.length,
      withoutMfa: gaps.length,
      roleAssignments: privileged.length,
      riskyUsers: risky,
      staleUsers: payload.directoryUsers ? stale.length : "not available",
      guests: payload.directoryUsers ? guests.length : "not available",
      appCredentials: payload.applications ? appCredentials.length : "not available",
    };
  });
}

function demoPayload(now: Date): EntraPayload {
  const users = demoUsers();
  const roleIds = new Map<string, string>();
  for (const u of users) if (u.role && !roleIds.has(u.role)) roleIds.set(u.role, `role-${roleIds.size + 1}`);
  const assignments: RoleAssignment[] = users
    .filter((u) => u.role)
    .map((u, i) => ({
      id: `ra-${i}`,
      roleDefinitionId: roleIds.get(u.role as string),
      principal: { "@odata.type": "#microsoft.graph.user", displayName: u.displayName, userPrincipalName: u.upn },
    }));
  assignments.push(
    {
      id: "ra-bg",
      roleDefinitionId: roleIds.get("Global Administrator"),
      principal: { "@odata.type": "#microsoft.graph.user", displayName: "Break Glass 01", userPrincipalName: `breakglass01@${users[0].upn.split("@")[1]}` },
    },
    {
      id: "ra-sp",
      roleDefinitionId: roleIds.get("User Administrator"),
      principal: { "@odata.type": "#microsoft.graph.servicePrincipal", displayName: "HR Sync Service", appId: "8f2c1d3e-0000-4000-8000-000000000042" },
    },
  );
  const risk = (i: number, level: string, state: string, age: number): RiskyUser => ({
    id: users[i].id,
    userPrincipalName: users[i].upn,
    userDisplayName: users[i].displayName,
    riskLevel: level,
    riskState: state,
    riskLastUpdatedDateTime: daysAgo(now, age),
  });
  // Most people signed in within the last three weeks. A handful have gone
  // quiet, one account has never been used, and one leaver is disabled.
  const staleByIndex = new Map(DEMO_STALE_USERS.map((s) => [s.index, s]));
  const directoryUsers: DirectoryUser[] = users.map((u, i) => {
    const quiet = staleByIndex.get(i);
    const r = rng(hashSeed(u.id));
    const lastSignIn = quiet ? quiet.daysInactive : i === DEMO_DISABLED_USER_INDEX ? 200 : 0.2 + r() * 20;
    return {
      id: u.id,
      displayName: u.displayName,
      userPrincipalName: u.upn,
      mail: u.upn,
      accountEnabled: i !== DEMO_DISABLED_USER_INDEX,
      userType: "Member",
      createdDateTime: daysAgo(now, quiet ? quiet.createdDaysAgo : 200 + Math.floor(r() * 1400)),
      signInActivity: lastSignIn == null ? null : { lastSignInDateTime: daysAgo(now, lastSignIn) },
    };
  });
  for (const g of demoGuests()) {
    directoryUsers.push({
      id: g.id,
      displayName: g.displayName,
      userPrincipalName: g.upn,
      mail: g.mail,
      accountEnabled: true,
      userType: "Guest",
      createdDateTime: daysAgo(now, g.createdDaysAgo),
      externalUserState: g.state,
      signInActivity: g.daysInactive == null ? null : { lastSignInDateTime: daysAgo(now, g.daysInactive) },
    });
  }
  const applications: AppRegistration[] = demoApps().map((app) => {
    const credentialsOf = (kind: "secret" | "certificate") =>
      app.credentials
        .filter((c) => c.kind === kind)
        .map((c) => ({
          keyId: c.keyId,
          displayName: c.name,
          hint: c.hint ?? null,
          endDateTime: daysAgo(now, -c.expiresInDays),
        }));
    return {
      id: app.id,
      appId: app.appId,
      displayName: app.displayName,
      passwordCredentials: credentialsOf("secret"),
      keyCredentials: credentialsOf("certificate"),
    };
  });

  return {
    directoryUsers,
    applications,
    riskyUsers: [risk(11, "high", "atRisk", 1.3), risk(52, "medium", "atRisk", 3.8), risk(8, "medium", "atRisk", 2.7)],
    registrations: users.map((u) => ({
      id: u.id,
      userPrincipalName: u.upn,
      userDisplayName: u.displayName,
      userType: "member",
      isAdmin: Boolean(u.role),
      isMfaRegistered: u.mfa,
      isMfaCapable: u.mfa,
      methodsRegistered: u.mfa ? ["microsoftAuthenticatorPush"] : [],
    })),
    assignments,
    roles: [...roleIds].map(([displayName, id]) => ({ id, displayName })),
  };
}

export const entra: Connector = {
  id: "entra",
  intervalMinutes: 360,
  hasDemo: true,
  isConfigured: isConnectorAppConfigured,
  async test() {
    await graphGet(LABEL, "/reports/authenticationMethods/userRegistrationDetails?$top=1");
    await graphGet(LABEL, "/roleManagement/directory/roleAssignments?$top=1");
    // The hygiene checks are optional: say which are available instead of failing.
    const signIns = await optional(() => graphGet(LABEL, `${USERS_PATH}&$top=1`));
    const apps = await optional(() => graphGet(LABEL, `${APPS_PATH}&$top=1`));
    const state = (value: unknown) => (value === null ? "not available" : "readable");
    return `Connected. MFA registration and role assignments are readable. Sign-in activity: ${state(signIns)}. App registrations: ${state(apps)}.`;
  },
  async sync(mode, { now }) {
    return applyEntra(mode === "live" ? await fetchLive() : demoPayload(now), now);
  },
  purge() {
    const db = getDb();
    db.transaction((tx) => {
      purgeAlerts(tx, "entra");
      purgePosture(tx, "entra");
      tx.delete(metricSnapshots).where(like(metricSnapshots.key, "identity.%")).run();
    });
  },
};
