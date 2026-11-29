// Display metadata shared by the UI and the server. No secrets, no logic.

export const CONNECTOR_IDS = [
  "tenable",
  "kev",
  "defender",
  "azure",
  "entra",
  "auvik",
  "jira",
  "teams",
] as const;

export type ConnectorId = (typeof CONNECTOR_IDS)[number];

export const CONNECTOR_META: Record<
  ConnectorId,
  { name: string; purpose: string; envVars: string[] }
> = {
  tenable: {
    name: "Tenable Vulnerability Management",
    purpose: "Vulnerability findings and scanned assets",
    envVars: ["TENABLE_ACCESS_KEY", "TENABLE_SECRET_KEY"],
  },
  kev: {
    name: "CISA KEV feed",
    purpose: "Flags vulnerabilities known to be exploited",
    envVars: ["KEV_FEED"],
  },
  defender: {
    name: "Microsoft Defender XDR",
    purpose: "Incidents, alerts and Microsoft Secure Score",
    envVars: ["ENTRA_TENANT_ID", "ENTRA_CONNECTOR_CLIENT_ID", "ENTRA_CONNECTOR_CERT_*"],
  },
  azure: {
    name: "Defender for Cloud (Azure)",
    purpose: "Azure security recommendations, secure score and alerts",
    envVars: ["AZURE_SUBSCRIPTION_IDS", "ENTRA_CONNECTOR_*"],
  },
  entra: {
    name: "Microsoft Entra ID",
    purpose: "Risky users, MFA registration and privileged roles",
    envVars: ["ENTRA_TENANT_ID", "ENTRA_CONNECTOR_CLIENT_ID", "ENTRA_CONNECTOR_CERT_*"],
  },
  auvik: {
    name: "Auvik",
    purpose: "Network alerts and device inventory",
    envVars: ["AUVIK_REGION", "AUVIK_USERNAME", "AUVIK_API_KEY"],
  },
  jira: {
    name: "Jira Cloud",
    purpose: "Creates remediation issues and syncs their status",
    envVars: ["JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY"],
  },
  teams: {
    name: "Microsoft Teams",
    purpose: "Posts alert notifications and the daily digest",
    envVars: ["TEAMS_WEBHOOK_URL"],
  },
};

export const SOURCE_LABEL: Record<string, string> = {
  tenable: "Tenable",
  defender: "Defender XDR",
  azure: "Defender for Cloud",
  entra: "Entra ID",
  auvik: "Auvik",
  kev: "CISA KEV",
  jira: "Jira",
  teams: "Teams",
};
