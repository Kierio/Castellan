// Topics that link equivalent controls across the four frameworks.
//
// This is a working suggestion written for this app, not an official
// crosswalk. Each control gets a topic once, on first start, from the keyword
// rules below; after that the topic is yours to change or clear.

export type Theme = { key: string; label: string; description: string };

export const THEMES: Theme[] = [
  { key: "mfa", label: "Multi-factor authentication", description: "A second factor on sign-in, above all for cloud services, remote access and administrators." },
  { key: "access_control", label: "Access and account management", description: "How accounts are created, authenticated, reviewed and removed." },
  { key: "privileged_access", label: "Privileged access", description: "Administrator accounts and special privileges, kept few and separate." },
  { key: "patching", label: "Patching and supported software", description: "Security updates applied on time, and nothing running that the vendor no longer supports." },
  { key: "vulnerability_management", label: "Vulnerability management", description: "Finding weaknesses, deciding what matters and seeing the fix through." },
  { key: "malware_protection", label: "Malware protection", description: "Anti-malware, application control and blocking of malicious sites." },
  { key: "secure_configuration", label: "Secure configuration", description: "Devices and software set up securely, with defaults changed and unneeded features off." },
  { key: "firewalls_network", label: "Firewalls and network security", description: "Boundary and host firewalls, network separation and secure network services." },
  { key: "asset_inventory", label: "Asset inventory", description: "Knowing which devices and software you have, and dealing with those you should not." },
  { key: "logging_monitoring", label: "Logging and monitoring", description: "Collecting logs and watching them for signs of trouble." },
  { key: "backup_recovery", label: "Backup and recovery", description: "Backups that exist, are protected from an attacker and have been restored in a test." },
  { key: "incident_response", label: "Incident response", description: "Spotting, reporting, handling and learning from security incidents." },
  { key: "awareness_training", label: "Awareness and training", description: "People know the threats they face and what to do about them." },
  { key: "supplier_management", label: "Supplier management", description: "Knowing your suppliers and cloud services, and checking their security." },
  { key: "data_protection_encryption", label: "Data protection and encryption", description: "Classifying, handling, encrypting, retaining and disposing of information." },
  { key: "physical_security", label: "Physical security", description: "Premises, equipment and media protected from physical access and damage." },
  { key: "policy_governance", label: "Policy and governance", description: "Policies, roles, legal duties and management oversight of security." },
  { key: "risk_management", label: "Risk management", description: "Identifying, assessing and treating security risks." },
  { key: "secure_development", label: "Secure development and change", description: "Security built into development, testing and changes to systems." },
  { key: "business_continuity", label: "Business continuity", description: "Keeping going, and recovering, when systems are disrupted." },
  { key: "hr_security", label: "People and HR security", description: "Screening, terms of employment and what happens when someone leaves." },
];

export const THEME_KEYS = THEMES.map((t) => t.key);

const BY_KEY = new Map(THEMES.map((t) => [t.key, t]));

export function themeLabel(key: string | null | undefined): string | null {
  return key ? (BY_KEY.get(key)?.label ?? key) : null;
}

/**
 * Groups whose controls all share a topic, whatever their individual labels
 * say (a training topic called "authentication best practice" is still
 * training). Checked before the title rules.
 */
const GROUP_RULES: [RegExp, string][] = [
  [/awareness and training/, "awareness_training"],
  [/^firewalls$/, "firewalls_network"],
  [/malware/, "malware_protection"],
  [/security update management/, "patching"],
  [/data recovery/, "backup_recovery"],
  [/audit logs/, "logging_monitoring"],
  [/incident response/, "incident_response"],
  [/^7 physical$/, "physical_security"],
  [/^respond$/, "incident_response"],
];

/** First match wins, so the order is part of the rules. */
const TITLE_RULES: [RegExp, string][] = [
  [/firewall/, "firewalls_network"],
  [/\bmfa\b|multi-factor|secure authentication/, "mfa"],
  [/malware|malicious|auto-?run|web filtering|dns filtering|signature updates/, "malware_protection"],
  [/supplier|supply chain|service provider|cloud services/, "supplier_management"],
  [/incident|security events?|adverse event|collection of evidence/, "incident_response"],
  [/business continuity|disruption|redundancy|resilience|capacity management/, "business_continuity"],
  [/backup|recovery/, "backup_recovery"],
  [/awareness|training/, "awareness_training"],
  [/source code|development|secure coding|secure architecture|application security|change management|separation of environments|test information|project management/, "secure_development"],
  [/administrator|admin accounts|privileged|special access privileges/, "privileged_access"],
  [/vulnerabilit|remediation process|threat intelligence/, "vulnerability_management"],
  [/patching|\bupdates?\b|up to date|supported/, "patching"],
  [/default (accounts|passwords)|default and guessable|secure configuration|configuration management|session lock|device unlock|securely manage|unneeded software|software installation|endpoint devices|platform security|approved applications/, "secure_configuration"],
  [/\bdata (management|inventory|retention|disposal|security|masking|leakage|handling)|encrypt|cryptograph|classification|labelling|information transfer|information deletion|protection of records|privacy|\bpii\b/, "data_protection_encryption"],
  [/segregation of duties|access|accounts?\b|passwords?|credentials|authenticat|identity/, "access_control"],
  [/inventory|\bassets?\b|unauthorised software/, "asset_inventory"],
  [/network/, "firewalls_network"],
  [/\blog(s|ging)?\b|monitoring|clock synchronisation/, "logging_monitoring"],
  [/\brisk\b/, "risk_management"],
  [/screening|terms of employment|disciplinary|termination|confidentiality agreements/, "hr_security"],
  [/polic(y|ies)|roles|responsibilit|acceptable use|legal|intellectual property|independent review|operating procedures|contact with|oversight|organisational context|remote working|audit testing/, "policy_governance"],
];

/** Controls whose short label would put them under the wrong topic. */
const REF_OVERRIDES: Record<string, string> = {
  "iso-27001:A.5.11": "hr_security", // return of assets is a leaver step, not inventory
  "nist-csf-2:RC.RP": "business_continuity", // recovery plan execution
};

/** Suggest a topic for a control from its label and group. Null when nothing fits. */
export function suggestTheme(title: string, group: string, frameworkSlug?: string, ref?: string): string | null {
  const override = frameworkSlug && ref ? REF_OVERRIDES[`${frameworkSlug}:${ref}`] : undefined;
  if (override) return override;
  const g = group.trim().toLowerCase();
  for (const [pattern, theme] of GROUP_RULES) if (pattern.test(g)) return theme;
  const t = title.trim().toLowerCase();
  for (const [pattern, theme] of TITLE_RULES) if (pattern.test(t)) return theme;
  return null;
}

// ── Starting links ─────────────────────────────────────────────────────
// Applied once, with the topics, to controls that have no link yet. Only
// pairings where the measure or task is plain evidence for the control. An
// empty string in the per-control tables means "no starting link" where the
// topic's default would be a stretch.

/** Topic → key of a live measure in domain/measures.ts. */
export const THEME_DEFAULT_MEASURE: Record<string, string> = {
  mfa: "mfa_registered",
  privileged_access: "global_admins",
  patching: "patch_sla_high_critical",
  vulnerability_management: "patch_sla_high_critical",
  asset_inventory: "scanner_coverage",
  supplier_management: "supplier_reviews_current",
  risk_management: "risk_reviews_current",
};

/** Individual controls where a more exact measure exists than the topic's, or none fits. */
export const REF_DEFAULT_MEASURE: Record<string, string> = {
  "cyber-essentials:CE-MP-1": "edr_coverage",
  "cyber-essentials:CE-MP-3": "edr_coverage",
  "cis-v8-ig1:10.1": "edr_coverage",
  "iso-27001:A.8.7": "edr_coverage",
  "cis-v8-ig1:6.5": "admin_mfa",
  "cis-v8-ig1:1.2": "unmanaged_devices",
  "cis-v8-ig1:5.3": "stale_accounts",
  "cis-v8-ig1:6.2": "stale_accounts",
  "cyber-essentials:CE-AC-3": "stale_accounts",
  "cyber-essentials:CE-SC-1": "stale_accounts",
  "iso-27001:A.5.7": "kev_open",
  "iso-27001:A.5.27": "incidents_lessons",
  "iso-27001:A.5.1": "policy_reviews_current",
  "nist-csf-2:GV.PO": "policy_reviews_current",
  "iso-27001:A.8.18": "",
};

/** Topic → slug of a recurring task in seed/content.ts whose completion is evidence. */
export const THEME_DEFAULT_TASK: Record<string, string> = {
  mfa: "m-mfa",
  privileged_access: "m-privileged",
  access_control: "q-access",
  patching: "m-patch",
  vulnerability_management: "w-vulns",
  firewalls_network: "m-firewall",
  asset_inventory: "w-coverage",
  backup_recovery: "m-restore",
  incident_response: "q-tabletop",
  awareness_training: "a-training",
  supplier_management: "a-suppliers",
  risk_management: "q-risks",
  business_continuity: "a-dr",
};

export const REF_DEFAULT_TASK: Record<string, string> = {
  "cis-v8-ig1:5.3": "m-jml",
  "cis-v8-ig1:6.2": "m-jml",
  "cyber-essentials:CE-AC-3": "m-jml",
  "cyber-essentials:CE-SC-1": "m-jml",
  "iso-27001:A.5.1": "a-policies",
  "iso-27001:A.5.10": "a-policies",
  "iso-27001:A.5.36": "a-policies",
  "nist-csf-2:GV.PO": "a-policies",
  "iso-27001:A.8.6": "",
  "iso-27001:A.8.18": "",
};

function pick(perRef: Record<string, string>, perTheme: Record<string, string>, key: string, theme: string | null) {
  const exact = perRef[key];
  if (exact !== undefined) return exact || null;
  return (theme ? perTheme[theme] : undefined) ?? null;
}

export function defaultMeasureFor(frameworkSlug: string, ref: string, theme: string | null): string | null {
  return pick(REF_DEFAULT_MEASURE, THEME_DEFAULT_MEASURE, `${frameworkSlug}:${ref}`, theme);
}

export function defaultTaskFor(frameworkSlug: string, ref: string, theme: string | null): string | null {
  return pick(REF_DEFAULT_TASK, THEME_DEFAULT_TASK, `${frameworkSlug}:${ref}`, theme);
}
