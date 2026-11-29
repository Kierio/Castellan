import "server-only";
import { eq, sql, type SQL } from "drizzle-orm";
import { DAY_MS } from "@/lib/format";
import { requireUser } from "@/server/auth/guard";
import { isJiraConfigured } from "@/server/connectors/jira";
import { getDb } from "@/server/db/client";
import { kevEntries, remediations, vulnerabilities } from "@/server/db/schema";
import { DUE_SOON_DAYS } from "@/server/domain/sla";
import { exceptedSql, getSlaPolicy, slaDueSql } from "@/server/metrics";

export type VulnFilters = {
  q?: string;
  severity?: string;
  kev?: boolean;
  sla?: string;
  unassigned?: boolean;
};

export type VulnListRow = {
  id: number;
  pluginId: string;
  name: string;
  severity: number;
  cvss: number | null;
  vpr: number | null;
  kev: number;
  kevRansomware: number;
  exploitAvailable: number;
  cves: string;
  openCount: number;
  nextDue: number | null;
  breached: number;
  excepted: number;
  firstSeen: number;
};

export type RemediationSummary = {
  id: number;
  ref: string;
  vulnerabilityId: number;
  status: string;
  owner: string;
  jiraKey: string | null;
  jiraUrl: string | null;
  jiraStatus: string | null;
};

const ACTIVE_REMEDIATION = sql`EXISTS (SELECT 1 FROM remediation r WHERE r.vulnerabilityId = v.id AND r.status IN ('open', 'in_progress'))`;

/** Open vulnerabilities, one row each, ordered by how urgently they need fixing. */
export async function listVulnerabilities(filters: VulnFilters, page: number, pageSize = 25) {
  await requireUser();
  const db = getDb();
  const now = Date.now();
  const policy = getSlaPolicy();

  const where: SQL[] = [];
  if (filters.q) {
    const like = `%${filters.q}%`;
    where.push(sql`(v.name LIKE ${like} OR v.cves LIKE ${like.toUpperCase()} OR v.pluginId = ${filters.q})`);
  }
  if (filters.severity === "3plus") where.push(sql`v.severity >= 3`);
  else if (["1", "2", "3", "4"].includes(filters.severity ?? "")) {
    where.push(sql`v.severity = ${Number(filters.severity)}`);
  }
  if (filters.kev) where.push(sql`v.kev = 1`);
  if (filters.unassigned) where.push(sql`NOT ${ACTIVE_REMEDIATION}`);
  const whereSql = where.length ? sql`WHERE ${sql.join(where, sql` AND `)}` : sql``;

  const having =
    filters.sla === "breached"
      ? sql`HAVING breached > 0`
      : filters.sla === "due_soon"
        ? sql`HAVING nextDue >= ${now} AND nextDue < ${now + DUE_SOON_DAYS * DAY_MS}`
        : sql``;

  const base = sql`WITH o AS (
      SELECT f.vulnerabilityId AS vid, f.firstSeen AS firstSeen, ${slaDueSql(policy)} AS due, ${exceptedSql(now)} AS excepted
      FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId WHERE f.state != 'fixed'
    ), g AS (
      SELECT v.id AS id, v.pluginId AS pluginId, v.name AS name, v.severity AS severity, v.cvss AS cvss, v.vpr AS vpr,
        v.kev AS kev, v.kevRansomware AS kevRansomware, v.exploitAvailable AS exploitAvailable, v.cves AS cves,
        count(*) AS openCount,
        min(CASE WHEN o.excepted = 0 THEN o.due END) AS nextDue,
        sum(CASE WHEN o.excepted = 0 AND o.due < ${now} THEN 1 ELSE 0 END) AS breached,
        sum(o.excepted) AS excepted,
        min(o.firstSeen) AS firstSeen
      FROM o JOIN vulnerability v ON v.id = o.vid ${whereSql} GROUP BY v.id ${having}
    )`;

  const total = db.get<{ n: number }>(sql`${base} SELECT count(*) AS n FROM g`)?.n ?? 0;
  const rows = db.all<VulnListRow>(
    sql`${base} SELECT * FROM g ORDER BY kev DESC, severity DESC, coalesce(vpr, 0) DESC, openCount DESC, name
        LIMIT ${pageSize} OFFSET ${(page - 1) * pageSize}`,
  );

  const active = db.all<RemediationSummary>(
    sql`SELECT id, ref, vulnerabilityId, status, owner, jiraKey, jiraUrl, jiraStatus FROM remediation
        WHERE status IN ('open', 'in_progress') ORDER BY id`,
  );
  const remediationByVuln = new Map(active.map((r) => [r.vulnerabilityId, r]));

  return {
    rows: rows.map((r) => ({
      ...r,
      cves: JSON.parse(r.cves || "[]") as string[],
      remediation: remediationByVuln.get(r.id) ?? null,
    })),
    total,
    pageCount: Math.max(1, Math.ceil(total / pageSize)),
    now,
  };
}

export type FindingRow = {
  id: number;
  port: number;
  protocol: string;
  state: "open" | "reopened" | "fixed";
  firstSeen: number;
  lastSeen: number;
  fixedAt: number | null;
  assetId: number;
  hostname: string;
  ip: string | null;
  os: string | null;
  criticality: string;
  due: number | null;
  excepted: number;
};

export async function getVulnerability(id: number) {
  await requireUser();
  const db = getDb();
  const vuln = db.select().from(vulnerabilities).where(eq(vulnerabilities.id, id)).get();
  if (!vuln) return null;
  const now = Date.now();
  const policy = getSlaPolicy();

  const findings = db.all<FindingRow>(
    sql`SELECT f.id AS id, f.port AS port, f.protocol AS protocol, f.state AS state, f.firstSeen AS firstSeen,
          f.lastSeen AS lastSeen, f.fixedAt AS fixedAt, a.id AS assetId, a.hostname AS hostname, a.ip AS ip,
          a.os AS os, a.criticality AS criticality, ${slaDueSql(policy)} AS due, ${exceptedSql(now)} AS excepted
        FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId JOIN asset a ON a.id = f.assetId
        WHERE f.vulnerabilityId = ${id}
        ORDER BY (f.state = 'fixed'), CASE a.criticality WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'normal' THEN 2 ELSE 3 END, a.hostname`,
  );
  const items = db
    .select()
    .from(remediations)
    .where(eq(remediations.vulnerabilityId, id))
    .orderBy(sql`${remediations.id} DESC`)
    .all();
  const exceptionRows = db.all<ExceptionRow>(sql`${EXCEPTION_SELECT} WHERE e.vulnerabilityId = ${id} ORDER BY e.id DESC`);
  const kev = vuln.cves.length
    ? db.select().from(kevEntries).all().filter((k) => vuln.cves.includes(k.cve))
    : [];

  const open = findings.filter((f) => f.state !== "fixed");
  const dueDates = open.filter((f) => !f.excepted && f.due != null).map((f) => f.due as number);
  return {
    vuln,
    findings,
    open,
    remediations: items,
    exceptions: exceptionRows,
    kev,
    earliestDue: dueDates.length ? Math.min(...dueDates) : null,
    jiraLive: isJiraConfigured(),
    now,
  };
}

export type RemediationRow = {
  id: number;
  ref: string;
  vulnerabilityId: number;
  title: string;
  owner: string;
  status: "open" | "in_progress" | "done" | "cancelled";
  dueAt: number | null;
  notes: string | null;
  jiraKey: string | null;
  jiraUrl: string | null;
  jiraStatus: string | null;
  createdAt: number;
  severity: number;
  kev: number;
  openCount: number;
};

export async function listRemediations() {
  await requireUser();
  return {
    rows: getDb().all<RemediationRow>(
      sql`SELECT r.id AS id, r.ref AS ref, r.vulnerabilityId AS vulnerabilityId, r.title AS title, r.owner AS owner,
            r.status AS status, r.dueAt AS dueAt, r.notes AS notes, r.jiraKey AS jiraKey, r.jiraUrl AS jiraUrl,
            r.jiraStatus AS jiraStatus, r.createdAt AS createdAt, v.severity AS severity, v.kev AS kev,
            (SELECT count(*) FROM finding f WHERE f.vulnerabilityId = r.vulnerabilityId AND f.state != 'fixed') AS openCount
          FROM remediation r JOIN vulnerability v ON v.id = r.vulnerabilityId
          ORDER BY CASE r.status WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 WHEN 'done' THEN 2 ELSE 3 END, r.dueAt, r.id DESC`,
    ),
    now: Date.now(),
  };
}

export type ExceptionRow = {
  id: number;
  vulnerabilityId: number;
  assetId: number | null;
  justification: string;
  approver: string;
  expiresAt: number;
  riskId: number | null;
  createdAt: number;
  createdBy: string;
  revokedAt: number | null;
  vulnName: string;
  severity: number;
  assetName: string | null;
};

const EXCEPTION_SELECT = sql`SELECT e.id AS id, e.vulnerabilityId AS vulnerabilityId, e.assetId AS assetId,
  e.justification AS justification, e.approver AS approver, e.expiresAt AS expiresAt, e.riskId AS riskId,
  e.createdAt AS createdAt, e.createdBy AS createdBy, e.revokedAt AS revokedAt, v.name AS vulnName,
  v.severity AS severity, a.hostname AS assetName
  FROM exception e JOIN vulnerability v ON v.id = e.vulnerabilityId LEFT JOIN asset a ON a.id = e.assetId`;

export async function listExceptions() {
  await requireUser();
  return {
    rows: getDb().all<ExceptionRow>(sql`${EXCEPTION_SELECT} ORDER BY (e.revokedAt IS NOT NULL), e.expiresAt`),
    now: Date.now(),
  };
}

/** Counts for the section tabs. */
export async function getVulnTabCounts() {
  await requireUser();
  const db = getDb();
  const now = Date.now();
  return {
    remediation:
      db.get<{ n: number }>(sql`SELECT count(*) AS n FROM remediation WHERE status IN ('open', 'in_progress')`)?.n ?? 0,
    exceptions:
      db.get<{ n: number }>(sql`SELECT count(*) AS n FROM exception WHERE revokedAt IS NULL AND expiresAt > ${now}`)?.n ?? 0,
  };
}
