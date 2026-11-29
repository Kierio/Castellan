import {
  index,
  integer,
  primaryKey,
  real,
  sqliteTable,
  text,
  uniqueIndex,
} from "drizzle-orm/sqlite-core";

const ts = () => integer({ mode: "timestamp_ms" });
const bool = () => integer({ mode: "boolean" });
const id = () => integer().primaryKey({ autoIncrement: true });

// ── Auth & platform ────────────────────────────────────────────────────

export const sessions = sqliteTable("session", {
  /** SHA-256 of the cookie token; the raw token is never stored. */
  id: text().primaryKey(),
  userId: text().notNull(),
  name: text().notNull(),
  email: text().notNull(),
  role: text({ enum: ["Admin", "Viewer"] }).notNull(),
  createdAt: ts().notNull(),
  expiresAt: ts().notNull(),
});

export const authFlows = sqliteTable("auth_flow", {
  state: text().primaryKey(),
  codeVerifier: text().notNull(),
  nonce: text().notNull(),
  returnTo: text().notNull(),
  createdAt: ts().notNull(),
});

export const auditLog = sqliteTable(
  "audit_log",
  {
    id: id(),
    at: ts().notNull(),
    actor: text().notNull(),
    action: text().notNull(),
    target: text(),
    detail: text(),
  },
  (t) => [index("audit_at_idx").on(t.at)],
);

export const settings = sqliteTable("setting", {
  key: text().primaryKey(),
  value: text({ mode: "json" }).notNull(),
});

export const connectorState = sqliteTable("connector_state", {
  id: text().primaryKey(),
  mode: text({ enum: ["live", "demo", "off"] }).notNull(),
  lastStatus: text({ enum: ["never", "ok", "error"] }).notNull().default("never"),
  lastError: text(),
  lastRunAt: ts(),
  lastSuccessAt: ts(),
  nextRunAt: ts(),
  leaseUntil: ts(),
  cursor: text({ mode: "json" }).$type<Record<string, unknown>>(),
});

export const syncRuns = sqliteTable(
  "sync_run",
  {
    id: id(),
    connector: text().notNull(),
    mode: text({ enum: ["live", "demo"] }).notNull(),
    actor: text().notNull(),
    startedAt: ts().notNull(),
    finishedAt: ts(),
    status: text({ enum: ["running", "ok", "error"] }).notNull(),
    summary: text(),
    error: text(),
  },
  (t) => [index("sync_run_started_idx").on(t.startedAt)],
);

export const notifications = sqliteTable(
  "notification",
  {
    id: id(),
    at: ts().notNull(),
    kind: text().notNull(),
    title: text().notNull(),
    body: text().notNull(),
    url: text(),
    delivered: bool().notNull(),
    error: text(),
  },
  (t) => [index("notification_at_idx").on(t.at)],
);

export const metricSnapshots = sqliteTable(
  "metric_snapshot",
  {
    /** Local calendar day, YYYY-MM-DD. */
    day: text().notNull(),
    key: text().notNull(),
    value: real().notNull(),
  },
  (t) => [primaryKey({ columns: [t.day, t.key] })],
);

// ── Assets ─────────────────────────────────────────────────────────────

export const assets = sqliteTable(
  "asset",
  {
    id: id(),
    /** Normalised short hostname (or IP when no name), used to merge sources. */
    key: text().notNull(),
    hostname: text().notNull(),
    fqdn: text(),
    ip: text(),
    mac: text(),
    os: text(),
    type: text({
      enum: ["workstation", "server", "network", "cloud", "printer", "mobile", "other"],
    })
      .notNull()
      .default("other"),
    criticality: text({ enum: ["low", "normal", "high", "critical"] })
      .notNull()
      .default("normal"),
    owner: text(),
    notes: text(),
    tenableId: text(),
    tenableSeenAt: ts(),
    defenderId: text(),
    defenderSeenAt: ts(),
    auvikId: text(),
    auvikSeenAt: ts(),
    azureId: text(),
    azureSeenAt: ts(),
  },
  (t) => [uniqueIndex("asset_key_idx").on(t.key)],
);

// ── Vulnerabilities ────────────────────────────────────────────────────

export const vulnerabilities = sqliteTable(
  "vulnerability",
  {
    id: id(),
    pluginId: text().notNull(),
    name: text().notNull(),
    /** 0 info · 1 low · 2 medium · 3 high · 4 critical */
    severity: integer().notNull(),
    cvss: real(),
    vpr: real(),
    cves: text({ mode: "json" }).$type<string[]>().notNull(),
    family: text(),
    synopsis: text(),
    solution: text(),
    exploitAvailable: bool().notNull().default(false),
    kev: bool().notNull().default(false),
    kevDueAt: ts(),
    kevRansomware: bool().notNull().default(false),
  },
  (t) => [uniqueIndex("vuln_plugin_idx").on(t.pluginId)],
);

export const findings = sqliteTable(
  "finding",
  {
    id: id(),
    vulnerabilityId: integer()
      .notNull()
      .references(() => vulnerabilities.id, { onDelete: "cascade" }),
    assetId: integer()
      .notNull()
      .references(() => assets.id, { onDelete: "cascade" }),
    port: integer().notNull().default(0),
    protocol: text().notNull().default("tcp"),
    state: text({ enum: ["open", "reopened", "fixed"] }).notNull(),
    firstSeen: ts().notNull(),
    lastSeen: ts().notNull(),
    fixedAt: ts(),
  },
  (t) => [
    uniqueIndex("finding_key_idx").on(t.vulnerabilityId, t.assetId, t.port, t.protocol),
    index("finding_asset_idx").on(t.assetId),
    index("finding_state_idx").on(t.state),
  ],
);

export const remediations = sqliteTable("remediation", {
  id: id(),
  ref: text().notNull(),
  vulnerabilityId: integer()
    .notNull()
    .references(() => vulnerabilities.id, { onDelete: "cascade" }),
  title: text().notNull(),
  owner: text().notNull(),
  status: text({ enum: ["open", "in_progress", "done", "cancelled"] })
    .notNull()
    .default("open"),
  dueAt: ts(),
  notes: text(),
  jiraKey: text(),
  jiraUrl: text(),
  jiraStatus: text(),
  jiraStatusCategory: text(),
  jiraSyncedAt: ts(),
  createdAt: ts().notNull(),
  createdBy: text().notNull(),
});

export const exceptions = sqliteTable("exception", {
  id: id(),
  vulnerabilityId: integer()
    .notNull()
    .references(() => vulnerabilities.id, { onDelete: "cascade" }),
  /** Null means the exception covers every affected asset. */
  assetId: integer().references(() => assets.id, { onDelete: "cascade" }),
  justification: text().notNull(),
  approver: text().notNull(),
  expiresAt: ts().notNull(),
  riskId: integer(),
  createdAt: ts().notNull(),
  createdBy: text().notNull(),
  revokedAt: ts(),
});

export const kevEntries = sqliteTable("kev_entry", {
  cve: text().primaryKey(),
  vendor: text(),
  product: text(),
  name: text(),
  dateAdded: text(),
  dueDate: text(),
  ransomware: bool().notNull().default(false),
});

// ── Alerts & incidents ─────────────────────────────────────────────────

export const incidents = sqliteTable("incident", {
  id: id(),
  ref: text().notNull(),
  title: text().notNull(),
  severity: integer().notNull(),
  type: text().notNull(),
  status: text({ enum: ["open", "contained", "resolved", "closed"] })
    .notNull()
    .default("open"),
  lead: text().notNull(),
  openedAt: ts().notNull(),
  closedAt: ts(),
  summary: text(),
  rootCause: text(),
  lessons: text(),
  playbookSlug: text(),
  /** Step index → completion record. */
  playbookProgress: text({ mode: "json" })
    .$type<Record<string, { at: number; by: string }>>()
    .notNull(),
  isSample: bool().notNull().default(false),
});

export const incidentEvents = sqliteTable(
  "incident_event",
  {
    id: id(),
    incidentId: integer()
      .notNull()
      .references(() => incidents.id, { onDelete: "cascade" }),
    at: ts().notNull(),
    author: text().notNull(),
    kind: text({ enum: ["note", "action", "status", "evidence"] }).notNull(),
    note: text().notNull(),
  },
  (t) => [index("incident_event_incident_idx").on(t.incidentId)],
);

export const alerts = sqliteTable(
  "alert",
  {
    id: id(),
    source: text({ enum: ["defender", "azure", "entra", "auvik"] }).notNull(),
    externalId: text().notNull(),
    kind: text().notNull(),
    title: text().notNull(),
    severity: integer().notNull(),
    category: text(),
    entity: text(),
    sourceStatus: text(),
    url: text(),
    detail: text(),
    firstSeen: ts().notNull(),
    lastUpdated: ts().notNull(),
    triage: text({ enum: ["new", "investigating", "closed"] })
      .notNull()
      .default("new"),
    resolution: text({ enum: ["true_positive", "false_positive", "benign"] }),
    assignee: text(),
    notes: text(),
    triagedAt: ts(),
    triagedBy: text(),
    incidentId: integer().references(() => incidents.id, { onDelete: "set null" }),
    notifiedAt: ts(),
  },
  (t) => [
    uniqueIndex("alert_source_idx").on(t.source, t.externalId),
    index("alert_triage_idx").on(t.triage),
  ],
);

export const playbooks = sqliteTable("playbook", {
  slug: text().primaryKey(),
  name: text().notNull(),
  summary: text().notNull(),
  steps: text({ mode: "json" })
    .$type<{ phase: string; title: string; detail: string }[]>()
    .notNull(),
});

// ── Posture (Azure recommendations, Secure Score actions, identity) ────

export const postureItems = sqliteTable(
  "posture_item",
  {
    id: id(),
    source: text({ enum: ["defender", "azure", "entra"] }).notNull(),
    kind: text().notNull(),
    externalId: text().notNull(),
    title: text().notNull(),
    severity: integer().notNull(),
    resource: text(),
    detail: text(),
    url: text(),
    firstSeen: ts().notNull(),
    lastSeen: ts().notNull(),
  },
  (t) => [uniqueIndex("posture_key_idx").on(t.source, t.kind, t.externalId)],
);

// ── Governance ─────────────────────────────────────────────────────────

export const risks = sqliteTable("risk", {
  id: id(),
  ref: text().notNull(),
  title: text().notNull(),
  description: text(),
  category: text().notNull(),
  owner: text().notNull(),
  likelihood: integer().notNull(),
  impact: integer().notNull(),
  residualLikelihood: integer().notNull(),
  residualImpact: integer().notNull(),
  treatment: text({ enum: ["mitigate", "accept", "transfer", "avoid"] }).notNull(),
  treatmentPlan: text(),
  status: text({ enum: ["open", "treating", "accepted", "closed"] })
    .notNull()
    .default("open"),
  reviewAt: ts(),
  createdAt: ts().notNull(),
  updatedAt: ts().notNull(),
  isSample: bool().notNull().default(false),
});

export const taskTemplates = sqliteTable("task_template", {
  id: id(),
  slug: text().notNull().unique(),
  title: text().notNull(),
  description: text(),
  cadence: text({ enum: ["daily", "weekly", "monthly", "quarterly", "annual"] }).notNull(),
  category: text().notNull(),
  link: text(),
  active: bool().notNull().default(true),
});

export const taskInstances = sqliteTable(
  "task_instance",
  {
    id: id(),
    templateId: integer()
      .notNull()
      .references(() => taskTemplates.id, { onDelete: "cascade" }),
    /** 2026-11-30 · 2026-W49 · 2026-11 · 2026-Q4 · 2026 */
    periodKey: text().notNull(),
    dueAt: ts().notNull(),
    completedAt: ts(),
    completedBy: text(),
    notes: text(),
  },
  (t) => [uniqueIndex("task_instance_key_idx").on(t.templateId, t.periodKey)],
);

export const frameworks = sqliteTable("framework", {
  slug: text().primaryKey(),
  name: text().notNull(),
  version: text().notNull(),
  description: text().notNull(),
  sort: integer().notNull(),
});

export const controls = sqliteTable(
  "control",
  {
    id: id(),
    frameworkSlug: text()
      .notNull()
      .references(() => frameworks.slug, { onDelete: "cascade" }),
    ref: text().notNull(),
    title: text().notNull(),
    grp: text().notNull(),
    sort: integer().notNull(),
    status: text({ enum: ["not_started", "partial", "implemented", "not_applicable"] })
      .notNull()
      .default("not_started"),
    owner: text(),
    evidence: text(),
    notes: text(),
    reviewedAt: ts(),
    updatedBy: text(),
  },
  (t) => [uniqueIndex("control_ref_idx").on(t.frameworkSlug, t.ref)],
);

export type Role = "Admin" | "Viewer";
export type AssetRow = typeof assets.$inferSelect;
export type AlertRow = typeof alerts.$inferSelect;
export type IncidentRow = typeof incidents.$inferSelect;
export type RiskRow = typeof risks.$inferSelect;
export type ControlRow = typeof controls.$inferSelect;
export type RemediationRow = typeof remediations.$inferSelect;
