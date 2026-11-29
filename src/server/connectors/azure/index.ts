import "server-only";
import { like } from "drizzle-orm";
import { getAppToken, isConnectorAppConfigured } from "@/server/auth/msal";
import { getDb } from "@/server/db/client";
import { metricSnapshots } from "@/server/db/schema";
import { getEnv } from "@/server/env";
import { severityFromWord } from "@/lib/severity";
import { closeMissingAlerts, purgeAlerts, upsertAlerts, type AlertInput } from "../alerts";
import { clearAssetSource, createAssetUpserter, retireUnseenAssets } from "../assets";
import { daysAgo, demoHosts } from "../demo/org";
import { httpJson } from "../http";
import { purgePosture, recordMetric, recordReading, replacePostureItems, type PostureInput } from "../posture";
import type { Connector, SyncSummary } from "../types";

const LABEL = "Defender for Cloud";
const ENDPOINT =
  "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01";

// Rows as projected by the queries below.
export type AssessmentRow = { key: string; title: string; sev: string; rid: string; link?: string };
export type ScoreRow = { subscriptionId: string; current: number; max: number };
export type CloudAlertRow = {
  id: string;
  title: string;
  sev: string;
  status: string;
  time: string;
  entity?: string;
  link?: string;
};

const Q_ASSESSMENTS = `securityresources
| where type == 'microsoft.security/assessments'
| where properties.status.code == 'Unhealthy'
| project key = name, title = tostring(properties.displayName), sev = tostring(properties.metadata.severity), rid = tostring(properties.resourceDetails.Id), link = tostring(properties.links.azurePortal)`;

const Q_SCORES = `securityresources
| where type == 'microsoft.security/securescores'
| project subscriptionId, current = todouble(properties.score.current), max = todouble(properties.score.max)`;

const Q_ALERTS = `securityresources
| where type == 'microsoft.security/locations/alerts'
| where properties.Status == 'Active'
| project id, title = tostring(properties.AlertDisplayName), sev = tostring(properties.Severity), status = tostring(properties.Status), time = tostring(properties.TimeGeneratedUtc), entity = tostring(properties.CompromisedEntity), link = tostring(properties.AlertUri)`;

const Q_VMS = `securityresources
| where type == 'microsoft.security/assessments'
| extend rid = tolower(tostring(properties.resourceDetails.Id))
| where rid contains '/microsoft.compute/virtualmachines/'
| summarize by rid`;

const subscriptions = () =>
  (getEnv().AZURE_SUBSCRIPTION_IDS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

async function query<T>(kql: string): Promise<T[]> {
  const rows: T[] = [];
  let skipToken: string | undefined;
  do {
    const page = await httpJson<{ data?: T[]; $skipToken?: string }>(ENDPOINT, {
      label: LABEL,
      allowHosts: ["management.azure.com"],
      method: "POST",
      headers: { Authorization: `Bearer ${await getAppToken("https://management.azure.com")}` },
      body: {
        subscriptions: subscriptions(),
        query: kql,
        options: { resultFormat: "objectArray", $top: 1000, ...(skipToken ? { $skipToken: skipToken } : {}) },
      },
    });
    rows.push(...(page.data ?? []));
    skipToken = page.$skipToken;
  } while (skipToken && rows.length < 20_000);
  return rows;
}

type Payload = {
  assessments: AssessmentRow[];
  scores: ScoreRow[];
  alerts: CloudAlertRow[];
  vms: { rid: string }[];
};

const resourceName = (rid: string) => rid.split("/").filter(Boolean).pop() ?? rid;

/** One recommendation per assessment, listing the resources it affects. */
export function groupAssessments(rows: AssessmentRow[]): PostureInput[] {
  const groups = new Map<string, { row: AssessmentRow; resources: string[] }>();
  for (const row of rows) {
    const group = groups.get(row.key) ?? { row, resources: [] };
    group.resources.push(resourceName(row.rid));
    groups.set(row.key, group);
  }
  return [...groups.values()].map(({ row, resources }) => ({
    kind: "recommendation",
    externalId: row.key,
    title: row.title,
    severity: severityFromWord(row.sev),
    resource: resources.length === 1 ? resources[0] : `${resources.length} resources`,
    url: row.link ? (row.link.startsWith("http") ? row.link : `https://${row.link}`) : null,
    detail: { count: resources.length, resources: [...new Set(resources)].slice(0, 25) },
  }));
}

export function applyAzure(payload: Payload, now: Date): SyncSummary {
  const db = getDb();
  return db.transaction((tx) => {
    const recommendations = groupAssessments(payload.assessments);
    replacePostureItems(tx, "azure", "recommendation", recommendations, now);

    const current = payload.scores.reduce((sum, s) => sum + (s.current || 0), 0);
    const max = payload.scores.reduce((sum, s) => sum + (s.max || 0), 0);
    if (max > 0) {
      recordMetric(tx, "score.azure", (current / max) * 100, now);
      recordReading("score.azure", { current, max, at: now.getTime() });
    }

    const alerts: AlertInput[] = payload.alerts.map((a) => {
      const when = new Date(a.time);
      const at = Number.isNaN(when.getTime()) ? now : when;
      return {
        externalId: a.id,
        kind: "cloud_alert",
        title: a.title || "Defender for Cloud alert",
        severity: severityFromWord(a.sev),
        category: "Azure",
        entity: a.entity || null,
        sourceStatus: a.status,
        url: a.link || null,
        firstSeen: at,
        lastUpdated: at,
      };
    });
    upsertAlerts(tx, "azure", alerts, now);
    closeMissingAlerts(tx, "azure", alerts.map((a) => a.externalId), now);

    const upsertAsset = createAssetUpserter(tx, "azure", now);
    let vms = 0;
    for (const { rid } of payload.vms) {
      if (upsertAsset({ externalId: rid, hostname: resourceName(rid), type: "cloud" }) != null) vms++;
    }
    retireUnseenAssets(tx, "azure", now);

    return { recommendations: recommendations.length, alerts: alerts.length, vms };
  });
}

// ── Demo ───────────────────────────────────────────────────────────────

const DEMO_SUB = "11111111-2222-4333-8444-555555555555";
const rid = (type: string, name: string) =>
  `/subscriptions/${DEMO_SUB}/resourcegroups/rg-prod/providers/${type}/${name}`;
const vm = (name: string) => rid("microsoft.compute/virtualmachines", name);

function demoPayload(now: Date): Payload {
  const vms = demoHosts().filter((h) => h.inAzure).map((h) => h.name);
  const rec = (key: string, title: string, sev: string, resources: string[]): AssessmentRow[] =>
    resources.map((r) => ({
      key,
      title,
      sev,
      rid: r,
      link: "portal.azure.com/#blade/Microsoft_Azure_Security/RecommendationsBlade",
    }));
  const assessments = [
    ...rec("a-01", "Management ports of virtual machines should be protected with just-in-time network access control", "High", vms.slice(0, 4).map(vm)),
    ...rec("a-02", "Machines should have vulnerability findings resolved", "High", vms.map(vm)),
    ...rec("a-03", "Accounts with owner permissions on Azure resources should be MFA enabled", "High", [`/subscriptions/${DEMO_SUB}`]),
    ...rec("a-04", "Storage account public access should be disallowed", "High", [rid("microsoft.storage/storageaccounts", "hlprodfiles"), rid("microsoft.storage/storageaccounts", "hlbackups01")]),
    ...rec("a-05", "SQL servers should have vulnerability assessment configured", "High", [rid("microsoft.sql/servers", "hl-sql-prod")]),
    ...rec("a-06", "Internet-facing virtual machines should be protected with network security groups", "High", [vm("az-jump-01")]),
    ...rec("a-07", "Azure Backup should be enabled for virtual machines", "Low", vms.slice(0, 3).map(vm)),
    ...rec("a-08", "Machines should be configured to periodically check for missing system updates", "Low", vms.slice(2, 6).map(vm)),
    ...rec("a-09", "System updates should be installed on your machines (powered by Azure Update Manager)", "Medium", vms.slice(2, 5).map(vm)),
    ...rec("a-10", "Key vaults should have purge protection enabled", "Medium", [rid("microsoft.keyvault/vaults", "hl-kv-prod")]),
    ...rec("a-11", "Diagnostic logs in Key Vault should be enabled", "Low", [rid("microsoft.keyvault/vaults", "hl-kv-prod")]),
    ...rec("a-12", "Storage accounts should restrict network access using virtual network rules", "Medium", [rid("microsoft.storage/storageaccounts", "hlprodfiles"), rid("microsoft.storage/storageaccounts", "hlbackups01"), rid("microsoft.storage/storageaccounts", "hldiag")]),
    ...rec("a-13", "Subnets should be associated with a network security group", "Low", [rid("microsoft.network/virtualnetworks", "vnet-prod/subnets/snet-data")]),
    ...rec("a-14", "Guest accounts with owner permissions on Azure resources should be removed", "High", [`/subscriptions/${DEMO_SUB}`]),
    ...rec("a-15", "A maximum of 3 owners should be designated for subscriptions", "High", [`/subscriptions/${DEMO_SUB}`]),
    ...rec("a-16", "EDR solution should be installed on Virtual Machines", "High", [vm("az-fs-01")]),
    ...rec("a-17", "Secure transfer to storage accounts should be enabled", "High", [rid("microsoft.storage/storageaccounts", "hldiag")]),
    ...rec("a-18", "Azure DDoS Protection should be enabled", "Medium", [rid("microsoft.network/virtualnetworks", "vnet-prod")]),
  ];
  const alert = (n: number, title: string, sev: string, age: number, entity: string): CloudAlertRow => ({
    id: `/subscriptions/${DEMO_SUB}/providers/microsoft.security/locations/uksouth/alerts/demo-${n}`,
    title,
    sev,
    status: "Active",
    time: daysAgo(now, age),
    entity,
    link: "https://portal.azure.com/#blade/Microsoft_Azure_Security/AlertBlade",
  });
  return {
    assessments,
    scores: [{ subscriptionId: DEMO_SUB, current: 35.4, max: 58 }],
    alerts: [
      alert(1, "Suspicious authentication activity", "High", 0.7, "az-jump-01"),
      alert(2, "Unusual number of failed sign-in attempts to SQL server", "Medium", 2.5, "hl-sql-prod"),
      alert(3, "Traffic detected from IP addresses recommended for blocking", "Low", 4.2, "az-web-02"),
    ],
    vms: vms.map((name) => ({ rid: vm(name) })),
  };
}

export const azure: Connector = {
  id: "azure",
  intervalMinutes: 180,
  hasDemo: true,
  isConfigured: () => isConnectorAppConfigured() && subscriptions().length > 0,
  async test() {
    const scores = await query<ScoreRow>(Q_SCORES);
    return `Connected. ${scores.length} subscription${scores.length === 1 ? "" : "s"} reporting a secure score.`;
  },
  async sync(mode, { now }) {
    const payload: Payload =
      mode === "live"
        ? {
            assessments: await query<AssessmentRow>(Q_ASSESSMENTS),
            scores: await query<ScoreRow>(Q_SCORES),
            alerts: await query<CloudAlertRow>(Q_ALERTS),
            vms: await query<{ rid: string }>(Q_VMS),
          }
        : demoPayload(now);
    return applyAzure(payload, now);
  },
  purge() {
    const db = getDb();
    db.transaction((tx) => {
      purgeAlerts(tx, "azure");
      purgePosture(tx, "azure");
      clearAssetSource(tx, "azure");
      tx.delete(metricSnapshots).where(like(metricSnapshots.key, "score.azure%")).run();
    });
  },
};
