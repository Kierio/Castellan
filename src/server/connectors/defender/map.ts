import { severityFromWord } from "@/lib/severity";
import type { AlertInput } from "../alerts";
import type { AssetInput } from "../assets";
import type { PostureInput } from "../posture";

// Microsoft Graph security API shapes (v1.0), reduced to the fields used here.

export type GraphEvidence = {
  "@odata.type"?: string;
  deviceDnsName?: string;
  userAccount?: { userPrincipalName?: string; accountName?: string };
};

export type GraphAlert = {
  id?: string;
  title?: string;
  severity?: string;
  category?: string;
  status?: string;
  serviceSource?: string;
  evidence?: GraphEvidence[];
};

export type GraphIncident = {
  id?: string;
  displayName?: string;
  severity?: string;
  status?: string;
  classification?: string | null;
  determination?: string | null;
  assignedTo?: string | null;
  createdDateTime?: string;
  lastUpdateDateTime?: string;
  incidentWebUrl?: string;
  alerts?: GraphAlert[];
};

export type GraphSecureScore = {
  currentScore?: number;
  maxScore?: number;
  createdDateTime?: string;
  controlScores?: { controlName?: string; controlCategory?: string; score?: number; description?: string }[];
};

export type GraphControlProfile = {
  id?: string;
  title?: string;
  maxScore?: number;
  controlCategory?: string;
  implementationCost?: string;
  userImpact?: string;
  actionUrl?: string;
  deprecated?: boolean;
};

export type HuntingDevice = {
  DeviceId?: string;
  DeviceName?: string;
  OSPlatform?: string;
  DeviceType?: string;
  PublicIP?: string;
};

const date = (v: string | undefined, fallback: Date) => {
  const d = v ? new Date(v) : fallback;
  return Number.isNaN(d.getTime()) ? fallback : d;
};

function entityOf(alerts: GraphAlert[]): string | null {
  for (const alert of alerts) {
    for (const e of alert.evidence ?? []) {
      if (e.deviceDnsName) return e.deviceDnsName.split(".")[0];
    }
  }
  for (const alert of alerts) {
    for (const e of alert.evidence ?? []) {
      const user = e.userAccount?.userPrincipalName ?? e.userAccount?.accountName;
      if (user) return user;
    }
  }
  return null;
}

export function mapIncident(incident: GraphIncident, now: Date): AlertInput | null {
  if (!incident.id) return null;
  const alerts = incident.alerts ?? [];
  const status = incident.status ?? "active";
  return {
    externalId: incident.id,
    kind: "incident",
    title: incident.displayName ?? `Incident ${incident.id}`,
    severity: severityFromWord(incident.severity),
    category: alerts.find((a) => a.category)?.category ?? null,
    entity: entityOf(alerts),
    sourceStatus: status,
    url: incident.incidentWebUrl ?? null,
    detail: {
      alertCount: alerts.length,
      classification: incident.classification ?? null,
      determination: incident.determination ?? null,
      assignedTo: incident.assignedTo ?? null,
      alerts: alerts.slice(0, 10).map((a) => ({
        title: a.title,
        severity: a.severity,
        category: a.category,
        service: a.serviceSource,
      })),
    },
    firstSeen: date(incident.createdDateTime, now),
    lastUpdated: date(incident.lastUpdateDateTime, now),
    resolvedAtSource: status === "resolved" || status === "redirected",
  };
}

/** Secure Score improvement actions that have not yet earned full points. */
export function mapSecureScoreActions(
  score: GraphSecureScore | undefined,
  profiles: GraphControlProfile[],
): PostureInput[] {
  if (!score) return [];
  const earned = new Map((score.controlScores ?? []).map((c) => [c.controlName, c.score ?? 0]));
  return profiles
    .filter((p) => p.id && !p.deprecated && (p.maxScore ?? 0) > 0)
    .map((p) => ({ profile: p, gap: (p.maxScore ?? 0) - (earned.get(p.id) ?? 0) }))
    .filter(({ gap }) => gap > 0.01)
    .sort((a, b) => b.gap - a.gap)
    .slice(0, 40)
    .map(({ profile, gap }) => ({
      kind: "secure_score_action",
      externalId: profile.id as string,
      title: profile.title ?? (profile.id as string),
      severity: gap >= 8 ? 3 : gap >= 4 ? 2 : 1,
      resource: profile.controlCategory ?? null,
      url: profile.actionUrl ?? null,
      detail: {
        points: Math.round(gap * 100) / 100,
        max: profile.maxScore,
        cost: profile.implementationCost,
        userImpact: profile.userImpact,
      },
    }));
}

export function mapHuntingDevice(d: HuntingDevice): AssetInput | null {
  if (!d.DeviceId || !d.DeviceName) return null;
  const os = d.OSPlatform ?? null;
  const serverLike = /server/i.test(`${d.DeviceType ?? ""} ${os ?? ""}`);
  return {
    externalId: d.DeviceId,
    hostname: d.DeviceName,
    fqdn: d.DeviceName.includes(".") ? d.DeviceName : null,
    os,
    type: serverLike ? "server" : /workstation|windows1|macos/i.test(`${d.DeviceType ?? ""} ${os ?? ""}`) ? "workstation" : undefined,
  };
}
