import { daysAgo, demoHosts, demoUsers, DEMO_DOMAIN } from "../demo/org";
import type {
  GraphControlProfile,
  GraphIncident,
  GraphSecureScore,
  HuntingDevice,
} from "./map";

type Seed = {
  title: string;
  severity: "high" | "medium" | "low" | "informational";
  category: string;
  service: string;
  status: "active" | "inProgress" | "resolved";
  age: number;
  device?: string;
  user?: number;
  alerts?: number;
};

const SEEDS: Seed[] = [
  { title: "Possible ransomware activity on one endpoint", severity: "high", category: "Ransomware", service: "microsoftDefenderForEndpoint", status: "active", age: 0.2, device: "HL-FS01", alerts: 4 },
  { title: "Credential access attempt via LSASS memory dump", severity: "high", category: "CredentialAccess", service: "microsoftDefenderForEndpoint", status: "active", age: 0.6, device: "HL-APP01", alerts: 2 },
  { title: "Password spray attack against multiple accounts", severity: "high", category: "InitialAccess", service: "microsoftDefenderForIdentity", status: "inProgress", age: 1.4, user: 11, alerts: 3 },
  { title: "Suspicious inbox forwarding rule created", severity: "medium", category: "Collection", service: "microsoftDefenderForOffice365", status: "active", age: 0.9, user: 23 },
  { title: "Email messages containing malicious URL removed after delivery", severity: "medium", category: "InitialAccess", service: "microsoftDefenderForOffice365", status: "active", age: 2.1, user: 37, alerts: 6 },
  { title: "Suspicious PowerShell command line", severity: "medium", category: "Execution", service: "microsoftDefenderForEndpoint", status: "active", age: 3.3, device: "HL-LT-014" },
  { title: "Anomalous token usage", severity: "medium", category: "DefenseEvasion", service: "microsoftDefenderForCloudApps", status: "inProgress", age: 4.0, user: 52 },
  { title: "Multi-stage incident involving Initial access & Execution on one endpoint", severity: "high", category: "Execution", service: "microsoftDefenderForEndpoint", status: "resolved", age: 9, device: "HL-LT-031", alerts: 5 },
  { title: "'Wacatac' malware was prevented", severity: "low", category: "Malware", service: "microsoftDefenderForEndpoint", status: "resolved", age: 5, device: "HL-LT-052" },
  { title: "User clicked a potentially malicious URL", severity: "low", category: "InitialAccess", service: "microsoftDefenderForOffice365", status: "active", age: 1.1, user: 64 },
  { title: "Unfamiliar sign-in properties", severity: "low", category: "InitialAccess", service: "azureAdIdentityProtection", status: "active", age: 2.8, user: 8 },
  { title: "Atypical travel", severity: "low", category: "InitialAccess", service: "azureAdIdentityProtection", status: "resolved", age: 12, user: 45 },
  { title: "Data loss prevention policy match: financial data shared externally", severity: "medium", category: "Exfiltration", service: "dataLossPrevention", status: "active", age: 6.5, user: 19 },
  { title: "Mimikatz credential theft tool detected", severity: "high", category: "CredentialAccess", service: "microsoftDefenderForEndpoint", status: "resolved", age: 17, device: "HL-WS-006", alerts: 2 },
  { title: "Suspicious scheduled task creation", severity: "medium", category: "Persistence", service: "microsoftDefenderForEndpoint", status: "resolved", age: 21, device: "HL-RDS01" },
  { title: "Connection to a known command-and-control domain blocked", severity: "medium", category: "CommandAndControl", service: "microsoftDefenderForEndpoint", status: "active", age: 0.4, device: "HL-LT-067" },
];

export function demoIncidents(now: Date): GraphIncident[] {
  const users = demoUsers();
  return SEEDS.map((s, i) => {
    const upn = s.user != null ? users[s.user].upn : undefined;
    return {
      id: String(4100 + i),
      displayName: s.device ? `${s.title} (${s.device})` : s.title,
      severity: s.severity,
      status: s.status,
      classification: s.status === "resolved" ? "truePositive" : null,
      determination: null,
      assignedTo: null,
      createdDateTime: daysAgo(now, s.age),
      lastUpdateDateTime: daysAgo(now, Math.max(0, s.age - 0.1)),
      incidentWebUrl: `https://security.microsoft.com/incident2/${4100 + i}/overview`,
      alerts: Array.from({ length: s.alerts ?? 1 }, (_, n) => ({
        id: `da${4100 + i}-${n}`,
        title: n === 0 ? s.title : `${s.title} (related activity ${n})`,
        severity: s.severity,
        category: s.category,
        status: s.status === "resolved" ? "resolved" : "new",
        serviceSource: s.service,
        evidence: [
          s.device
            ? { "@odata.type": "#microsoft.graph.security.deviceEvidence", deviceDnsName: `${s.device.toLowerCase()}.${DEMO_DOMAIN}` }
            : { "@odata.type": "#microsoft.graph.security.userEvidence", userAccount: { userPrincipalName: upn } },
        ],
      })),
    };
  });
}

const ACTIONS: [string, string, string, number, number, string, string][] = [
  ["AdminMFAV2", "Ensure multifactor authentication is enabled for all users in administrative roles", "Identity", 10, 8.57, "Low", "Low"],
  ["MFARegistrationV2", "Ensure multifactor authentication is enabled for all users", "Identity", 9, 8.19, "High", "High"],
  ["BlockLegacyAuthentication", "Ensure Conditional Access policies block legacy authentication", "Identity", 8, 0, "Moderate", "Moderate"],
  ["scid_2013", "Turn on Microsoft Defender Antivirus PUA protection in block mode", "Device", 9, 6.2, "Low", "Low"],
  ["scid_2504", "Block credential stealing from the Windows local security authority subsystem", "Device", 9, 2.1, "Low", "Low"],
  ["scid_2500", "Block executable content from email client and webmail", "Device", 9, 4.5, "Low", "Low"],
  ["scid_79", "Enable 'Local Security Authority (LSA) protection'", "Device", 8, 3.0, "Low", "Low"],
  ["mdo_safeattachmentpolicy", "Ensure Safe Attachments policy is enabled", "Apps", 8, 0, "Low", "Low"],
  ["mdo_antiphishingpolicy", "Enable impersonated user protection", "Apps", 8, 0, "Low", "Moderate"],
  ["exo_mailtipsenabled", "Ensure MailTips are enabled for end users", "Apps", 5, 0, "Low", "Low"],
  ["PWAgePolicyNew", "Ensure the 'Password expiration policy' is set to 'never expire'", "Identity", 8, 8, "Low", "Moderate"],
  ["OneAdmin", "Ensure that between two and four global admins are designated", "Identity", 1, 1, "Low", "Low"],
  ["scid_2060", "Update Microsoft Defender for Endpoint core components", "Device", 6, 5.4, "Low", "Low"],
  ["dlp_datalossprevention", "Ensure DLP policies are enabled", "Data", 10, 0, "High", "Moderate"],
  ["spo_legacy_auth", "Ensure modern authentication for SharePoint applications is required", "Apps", 6, 6, "Low", "Low"],
];

export function demoSecureScore(now: Date): { score: GraphSecureScore; profiles: GraphControlProfile[] } {
  const current = ACTIONS.reduce((sum, a) => sum + a[4], 0) + 348.7;
  const max = ACTIONS.reduce((sum, a) => sum + a[3], 0) + 529;
  return {
    score: {
      currentScore: Math.round(current * 100) / 100,
      maxScore: max,
      createdDateTime: now.toISOString(),
      controlScores: ACTIONS.map(([id, , category, , score]) => ({
        controlName: id,
        controlCategory: category,
        score,
      })),
    },
    profiles: ACTIONS.map(([id, title, category, maxScore, , cost, impact]) => ({
      id,
      title,
      maxScore,
      controlCategory: category,
      implementationCost: cost,
      userImpact: impact,
      actionUrl: "https://security.microsoft.com/securescore?viewid=actions",
    })),
  };
}

export function demoHuntingDevices(): HuntingDevice[] {
  return demoHosts()
    .filter((h) => h.inDefender)
    .map((h) => ({
      DeviceId: `mde-${h.name.toLowerCase()}`,
      DeviceName: h.fqdn,
      OSPlatform: /server/i.test(h.os) ? "WindowsServer2022" : /ubuntu/i.test(h.os) ? "Linux" : "Windows11",
      DeviceType: h.type === "workstation" ? "Workstation" : "Server",
    }));
}
