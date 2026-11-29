import "server-only";
import { like } from "drizzle-orm";
import { isConnectorAppConfigured } from "@/server/auth/msal";
import { getDb } from "@/server/db/client";
import { metricSnapshots } from "@/server/db/schema";
import { severityFromWord } from "@/lib/severity";
import { closeMissingAlerts, purgeAlerts, upsertAlerts, type AlertInput } from "../alerts";
import { daysAgo, demoUsers } from "../demo/org";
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
  principal?: {
    "@odata.type"?: string;
    displayName?: string;
    userPrincipalName?: string;
    appId?: string;
  };
};

export type RoleDefinition = { id?: string; displayName?: string };

type Payload = {
  /** Null when the tenant is not licensed for Identity Protection (Entra ID P2). */
  riskyUsers: RiskyUser[] | null;
  registrations: RegistrationDetail[];
  assignments: RoleAssignment[];
  roles: RoleDefinition[];
};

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

async function fetchLive(): Promise<Payload> {
  let riskyUsers: RiskyUser[] | null = null;
  try {
    riskyUsers = await graphGetAll<RiskyUser>(
      LABEL,
      "/identityProtection/riskyUsers?$filter=riskState eq 'atRisk' or riskState eq 'confirmedCompromised'&$top=200",
      1000,
    );
  } catch (error) {
    // 403 here usually means no Entra ID P2 licence. Carry on without it.
    if (!(error instanceof ConnectorError && error.status === 403)) throw error;
  }
  return {
    riskyUsers,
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

export function applyEntra(payload: Payload, now: Date): SyncSummary {
  const db = getDb();
  return db.transaction((tx) => {
    const members = payload.registrations.filter((r) => r.userType !== "guest");
    const gaps = mapMfaGaps(payload.registrations);
    replacePostureItems(tx, "entra", "mfa_gap", gaps, now);
    const privileged = mapPrivilegedRoles(payload.assignments, payload.roles);
    replacePostureItems(tx, "entra", "privileged_role", privileged, now);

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
    return { users: members.length, withoutMfa: gaps.length, roleAssignments: privileged.length, riskyUsers: risky };
  });
}

function demoPayload(now: Date): Payload {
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
  return {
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
    return "Connected. MFA registration and role assignments are readable.";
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
