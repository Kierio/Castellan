import "server-only";
import { and, eq, gt, inArray, isNull, sql, type SQL } from "drizzle-orm";
import { DAY_MS } from "@/lib/format";
import { requireUser } from "@/server/auth/guard";
import { entityKeyOf, relatedAlertsOf, RELATED_WINDOW_DAYS } from "@/server/connectors/alerts";
import { getDb } from "@/server/db/client";
import { alertRules, alerts, assets, incidents, playbooks, postureItems } from "@/server/db/schema";
import { ruleState, type RuleState } from "@/server/domain/alert-rules";
import { getSetting } from "@/server/settings";

export type AlertFilters = { triage?: string; source?: string; severity?: string; q?: string; entity?: string };

const SOURCES = ["defender", "azure", "entra", "auvik"] as const;

export async function listAlerts(filters: AlertFilters, page: number, pageSize = 30) {
  await requireUser();
  const db = getDb();
  const where: SQL[] = [];
  const triage = filters.triage ?? "new";
  if (triage === "new" || triage === "investigating" || triage === "closed") {
    where.push(eq(alerts.triage, triage));
  }
  if (filters.source && (SOURCES as readonly string[]).includes(filters.source)) {
    where.push(eq(alerts.source, filters.source as "defender"));
  }
  if (filters.severity === "3plus") where.push(sql`${alerts.severity} >= 3`);
  if (filters.q) {
    const like = `%${filters.q}%`;
    where.push(sql`(${alerts.title} LIKE ${like} OR ${alerts.entity} LIKE ${like})`);
  }
  if (filters.entity) where.push(eq(alerts.entityKey, filters.entity.toLowerCase()));
  const condition = where.length ? and(...where) : undefined;

  const total = db.select({ n: sql<number>`count(*)` }).from(alerts).where(condition).get()?.n ?? 0;
  const rows = db
    .select()
    .from(alerts)
    .where(condition)
    .orderBy(sql`${alerts.severity} DESC, ${alerts.firstSeen} DESC`)
    .limit(pageSize)
    .offset((page - 1) * pageSize)
    .all();

  const incidentIds = [...new Set(rows.map((r) => r.incidentId).filter((id): id is number => id != null))];
  const linked = incidentIds.length
    ? db.select({ id: incidents.id, ref: incidents.ref }).from(incidents).where(inArray(incidents.id, incidentIds)).all()
    : [];
  const refById = new Map(linked.map((i) => [i.id, i.ref]));

  return {
    rows: rows.map((r) => ({ ...r, incidentRef: r.incidentId ? (refById.get(r.incidentId) ?? null) : null })),
    total,
    pageCount: Math.max(1, Math.ceil(total / pageSize)),
    counts: triageCounts(),
    triage,
  };
}

function triageCounts() {
  const counts = { new: 0, investigating: 0, closed: 0 };
  for (const row of getDb().all<{ triage: keyof typeof counts; n: number }>(
    sql`SELECT triage, count(*) AS n FROM alert GROUP BY triage`,
  )) {
    counts[row.triage] = row.n;
  }
  return counts;
}

/** Counts for the tab strip, for views that do not load the alert list itself. */
export async function getAlertTabCounts() {
  await requireUser();
  const db = getDb();
  const activeRules =
    db
      .select({ n: sql<number>`count(*)` })
      .from(alertRules)
      .where(and(isNull(alertRules.revokedAt), gt(alertRules.expiresAt, new Date())))
      .get()?.n ?? 0;
  return { ...triageCounts(), rules: activeRules };
}

export type AlertGroup = {
  key: string;
  entity: string;
  total: number;
  fresh: number;
  severity: number;
  latest: number;
  sources: string[];
};

/**
 * Open alerts grouped by the device or person they are about, across every
 * tool. A group with more than one source is often one event seen twice.
 */
export async function listAlertGroups() {
  await requireUser();
  const db = getDb();
  const rows = db.all<Omit<AlertGroup, "sources"> & { sources: string }>(
    sql`SELECT entityKey AS key, min(entity) AS entity, count(*) AS total,
          sum(CASE WHEN triage = 'new' THEN 1 ELSE 0 END) AS fresh,
          max(severity) AS severity, max(firstSeen) AS latest,
          group_concat(DISTINCT source) AS sources
        FROM alert WHERE triage != 'closed' AND entityKey IS NOT NULL
        GROUP BY entityKey
        ORDER BY max(severity) DESC, count(DISTINCT source) DESC, count(*) DESC, max(firstSeen) DESC`,
  );
  const unnamed =
    db.get<{ n: number }>(sql`SELECT count(*) AS n FROM alert WHERE triage != 'closed' AND entityKey IS NULL`)?.n ?? 0;
  return {
    groups: rows.map((r): AlertGroup => ({ ...r, sources: r.sources ? r.sources.split(",").sort() : [] })),
    unnamed,
  };
}

export async function getAlert(id: number) {
  await requireUser();
  const db = getDb();
  const alert = db.select().from(alerts).where(eq(alerts.id, id)).get();
  if (!alert) return null;
  const incident = alert.incidentId
    ? (db.select().from(incidents).where(eq(incidents.id, alert.incidentId)).get() ?? null)
    : null;
  // If the alert names a machine we know, link to it.
  const key = alert.entity && !alert.entity.includes("@") ? entityKeyOf(alert.entity) : null;
  const asset = key ? (db.select().from(assets).where(eq(assets.key, key)).get() ?? null) : null;
  const openIncidents = db
    .select({ id: incidents.id, ref: incidents.ref, title: incidents.title })
    .from(incidents)
    .where(inArray(incidents.status, ["open", "contained"]))
    .all();
  const playbookList = db.select({ slug: playbooks.slug, name: playbooks.name }).from(playbooks).all();
  let detail: Record<string, unknown> | null = null;
  try {
    detail = alert.detail ? (JSON.parse(alert.detail) as Record<string, unknown>) : null;
  } catch {
    detail = null;
  }

  // Other alerts about the same device or person, from any tool.
  const related = relatedAlertsOf(db, { ...alert, entityKey: alert.entityKey ?? entityKeyOf(alert.entity) });
  const relatedIncidentIds = [...new Set(related.map((r) => r.incidentId).filter((v): v is number => v != null))];
  const relatedRefs = relatedIncidentIds.length
    ? new Map(
        db
          .select({ id: incidents.id, ref: incidents.ref })
          .from(incidents)
          .where(inArray(incidents.id, relatedIncidentIds))
          .all()
          .map((i) => [i.id, i.ref]),
      )
    : new Map<number, string>();
  const rule = alert.ruleId
    ? (db.select().from(alertRules).where(eq(alertRules.id, alert.ruleId)).get() ?? null)
    : null;

  return {
    alert,
    detail,
    incident,
    asset,
    openIncidents,
    playbooks: playbookList,
    related: related.map((r) => ({ ...r, incidentRef: r.incidentId ? (relatedRefs.get(r.incidentId) ?? null) : null })),
    relatedWindowDays: RELATED_WINDOW_DAYS,
    rule,
    now: Date.now(),
  };
}

export type DeviceContext = {
  kind: "device";
  key: string;
  /** Null when no tool has this device in its inventory. */
  asset: {
    id: number;
    hostname: string;
    type: string;
    criticality: string;
    owner: string | null;
    os: string | null;
    ip: string | null;
  } | null;
  seenBy: string[];
  /** Coverage problems worth knowing while triaging, e.g. "No Defender agent". */
  gaps: string[];
  openFindings: number;
  exploited: number;
  worst: { id: number; name: string; severity: number; kev: number }[];
  recentAlerts: number;
};

export type UserContext = {
  kind: "user";
  upn: string;
  /** False until the Entra ID connector has synced at least once. */
  entraSynced: boolean;
  mfaMissing: boolean;
  roles: string[];
  /** Days since the last sign-in, when the account is flagged as inactive. */
  staleDays: number | null;
  guest: boolean;
  risky: { id: number; title: string; severity: number } | null;
  recentAlerts: number;
};

export type AlertContext = DeviceContext | UserContext | { kind: "none" };

const RECENT_DAYS = 30;

/**
 * What the app already knows about the device or person an alert names, so
 * triage does not start with a visit to three other portals.
 */
export async function getAlertContext(alertId: number): Promise<AlertContext> {
  await requireUser();
  const db = getDb();
  const alert = db.select().from(alerts).where(eq(alerts.id, alertId)).get();
  const key = alert ? (alert.entityKey ?? entityKeyOf(alert.entity)) : null;
  if (!alert || !key) return { kind: "none" };

  const since = Date.now() - RECENT_DAYS * DAY_MS;
  const recentAlerts =
    db.get<{ n: number }>(
      sql`SELECT count(*) AS n FROM alert WHERE entityKey = ${key} AND id != ${alertId} AND firstSeen >= ${since}`,
    )?.n ?? 0;

  if (key.includes("@")) {
    const items = db
      .select({ kind: postureItems.kind, detail: postureItems.detail })
      .from(postureItems)
      .where(sql`${postureItems.source} = 'entra' AND lower(${postureItems.resource}) = ${key}`)
      .all();
    const detailOf = (text: string | null): Record<string, unknown> => {
      try {
        return text ? (JSON.parse(text) as Record<string, unknown>) : {};
      } catch {
        return {};
      }
    };
    const stale = items.find((i) => i.kind === "stale_user");
    const staleDays = stale ? Number(detailOf(stale.detail).daysInactive) : NaN;
    const risky =
      db
        .select({ id: alerts.id, title: alerts.title, severity: alerts.severity })
        .from(alerts)
        .where(
          sql`${alerts.source} = 'entra' AND ${alerts.kind} = 'risky_user' AND ${alerts.entityKey} = ${key}
              AND ${alerts.triage} != 'closed' AND ${alerts.id} != ${alertId}`,
        )
        .get() ?? null;
    return {
      kind: "user",
      upn: alert.entity ?? key,
      entraSynced: getSetting<unknown>("reading.identity", null) != null,
      mfaMissing: items.some((i) => i.kind === "mfa_gap"),
      roles: [
        ...new Set(
          items
            .filter((i) => i.kind === "privileged_role")
            .map((i) => detailOf(i.detail).role)
            .filter((r): r is string => typeof r === "string" && r !== ""),
        ),
      ].sort(),
      staleDays: stale ? (Number.isFinite(staleDays) ? staleDays : 0) : null,
      guest: items.some((i) => i.kind === "guest_user"),
      risky,
      recentAlerts,
    };
  }

  const asset = db.select().from(assets).where(eq(assets.key, key)).get();
  if (!asset) {
    return { kind: "device", key, asset: null, seenBy: [], gaps: [], openFindings: 0, exploited: 0, worst: [], recentAlerts };
  }
  const seen: [string, Date | null][] = [
    ["Tenable", asset.tenableSeenAt],
    ["Qualys", asset.qualysSeenAt],
    ["Defender", asset.defenderSeenAt],
    ["Auvik", asset.auvikSeenAt],
    ["Azure", asset.azureSeenAt],
  ];
  const gaps: string[] = [];
  // An endpoint agent is only expected on machines that can run one.
  if (!asset.defenderSeenAt && ["workstation", "server", "cloud"].includes(asset.type)) gaps.push("No Defender agent");
  if (!asset.tenableSeenAt && !asset.qualysSeenAt) gaps.push("Not scanned");

  const totals = db.get<{ open: number; exploited: number }>(
    sql`SELECT count(*) AS open, coalesce(sum(CASE WHEN v.kev = 1 THEN 1 ELSE 0 END), 0) AS exploited
        FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId
        WHERE f.assetId = ${asset.id} AND f.state != 'fixed'`,
  );
  const worst = db.all<{ id: number; name: string; severity: number; kev: number }>(
    sql`SELECT v.id AS id, v.name AS name, v.severity AS severity, v.kev AS kev
        FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId
        WHERE f.assetId = ${asset.id} AND f.state != 'fixed'
        GROUP BY v.id ORDER BY v.kev DESC, v.severity DESC, coalesce(v.cvss, 0) DESC, v.name LIMIT 5`,
  );
  return {
    kind: "device",
    key,
    asset: {
      id: asset.id,
      hostname: asset.hostname,
      type: asset.type,
      criticality: asset.criticality,
      owner: asset.owner,
      os: asset.os,
      ip: asset.ip,
    },
    seenBy: seen.filter(([, at]) => at != null).map(([name]) => name),
    gaps,
    openFindings: totals?.open ?? 0,
    exploited: totals?.exploited ?? 0,
    worst,
    recentAlerts,
  };
}

export type AlertRuleView = typeof alertRules.$inferSelect & { state: RuleState };

/** Every suppression rule, live ones first, with whether each is still in force. */
export async function listAlertRules() {
  await requireUser();
  const now = new Date();
  const order: Record<RuleState, number> = { active: 0, expired: 1, revoked: 2 };
  const rules = getDb()
    .select()
    .from(alertRules)
    .orderBy(sql`${alertRules.id} DESC`)
    .all()
    .map((rule): AlertRuleView => ({ ...rule, state: ruleState(rule, now) }))
    .sort((a, b) => order[a.state] - order[b.state]);
  return { rules, now: now.getTime() };
}
