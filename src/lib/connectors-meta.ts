// Display metadata shared by the UI and the server. No secrets, no logic.

export const CONNECTOR_IDS = [
  "tenable",
  "qualys",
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
  qualys: {
    name: "Qualys VMDR",
    purpose: "Vulnerability findings from Qualys Cloud Agents and scans",
    envVars: ["VULN_SCANNER=qualys", "QUALYS_API_URL", "QUALYS_USERNAME", "QUALYS_PASSWORD"],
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
    purpose: "Risky users, MFA, privileged roles, inactive accounts, guests and expiring app secrets",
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
    purpose: "Posts alerts, deadline breaches, sync failures and the daily digest",
    envVars: ["TEAMS_WEBHOOK_URL"],
  },
};

export const SOURCE_LABEL: Record<string, string> = {
  tenable: "Tenable",
  qualys: "Qualys",
  defender: "Defender XDR",
  azure: "Defender for Cloud",
  entra: "Entra ID",
  auvik: "Auvik",
  kev: "CISA KEV",
  jira: "Jira",
  teams: "Teams",
};

/** The vulnerability scanners. Only one is in use at a time (VULN_SCANNER). */
export const SCANNER_IDS = ["tenable", "qualys"] as const;
export type ScannerId = (typeof SCANNER_IDS)[number];
export const isScannerId = (id: string): id is ScannerId => (SCANNER_IDS as readonly string[]).includes(id);
/** What each scanner calls its own risk score. */
export const SCANNER_SCORE_LABEL: Record<ScannerId, string> = { tenable: "VPR", qualys: "QDS" };
/** What each scanner calls its own vulnerability ID. */
export const SCANNER_ID_LABEL: Record<ScannerId, string> = { tenable: "Plugin", qualys: "QID" };
