import "server-only";
import { eq, sql, type SQL } from "drizzle-orm";
import { DAY_MS } from "@/lib/format";
import { requireUser } from "@/server/auth/guard";
import { isJiraConfigured } from "@/server/connectors/jira";
import { activeScanner } from "@/server/connectors/scanner";
import { getDb } from "@/server/db/client";
import { kevEntries, remediations, vulnerabilities, type RemediationRow } from "@/server/db/schema";
import { fixKeyOf } from "@/server/domain/product";
import { ACTIVE_SQL, resolveOwner } from "@/server/domain/remediation";
import { DUE_SOON_DAYS } from "@/server/domain/sla";
import { exceptedSql, getSlaPolicy, slaDueSql } from "@/server/metrics";

export type VulnFilters = {
  q?: string;
  severity?: string;
  kev?: boolean;
  sla?: string;
  unassigned?: boolean;
  /** Product key, from the "By fix" view. */
  fix?: string;
};

export type VulnListRow = {
  id: number;
  source: "tenable" | "qualys";
  externalId: string;
  name: string;
  severity: number;
  cvss: number | null;
  vendorScore: number | null;
  product: string | null;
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

/** True for a vulnerability (alias v) already covered by a live remediation item. */
const ACTIVE_REMEDIATION = sql`EXISTS (SELECT 1 FROM remediation_vuln rv JOIN remediation r ON r.id = rv.remediationId WHERE rv.vulnerabilityId = v.id AND r.status IN ${ACTIVE_SQL})`;

/** Open vulnerabilities, one row each, ordered by how urgently they need fixing. */
export async function listVulnerabilities(filters: VulnFilters, page: number, pageSize = 25) {
  await requireUser();
  const db = getDb();
  const now = Date.now();
  const policy = getSlaPolicy();

  const where: SQL[] = [];
  if (filters.q) {
    const like = `%${filters.q}%`;
    where.push(sql`(v.name LIKE ${like} OR v.cves LIKE ${like.toUpperCase()} OR v.externalId = ${filters.q} OR v.product LIKE ${like})`);
  }
  if (filters.severity === "3plus") where.push(sql`v.severity >= 3`);
  else if (["1", "2", "3", "4"].includes(filters.severity ?? "")) {
    where.push(sql`v.severity = ${Number(filters.severity)}`);
  }
  if (filters.kev) where.push(sql`v.kev = 1`);
  if (filters.unassigned) where.push(sql`NOT ${ACTIVE_REMEDIATION}`);
  if (filters.fix) where.push(sql`lower(v.product) = ${filters.fix}`);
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
      SELECT v.id AS id, v.source AS source, v.externalId AS externalId, v.name AS name, v.severity AS severity,
        v.cvss AS cvss, v.vendorScore AS vendorScore, v.product AS product,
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
    sql`${base} SELECT * FROM g ORDER BY kev DESC, severity DESC, coalesce(cvss, 0) DESC, openCount DESC, name
        LIMIT ${pageSize} OFFSET ${(page - 1) * pageSize}`,
  );

  const active = db.all<RemediationSummary>(
    sql`SELECT r.id AS id, r.ref AS ref, rv.vulnerabilityId AS vulnerabilityId, r.status AS status, r.owner AS owner,
          r.jiraKey AS jiraKey, r.jiraUrl AS jiraUrl, r.jiraStatus AS jiraStatus
        FROM remediation r JOIN remediation_vuln rv ON rv.remediationId = r.id
        WHERE r.status IN ${ACTIVE_SQL} ORDER BY r.id`,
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
    scanner: activeScanner(),
    now,
  };
}

export type FixGroup = {
  fixKey: string;
  product: string;
  vulns: number;
  devices: number;
  severity: number;
  kev: number;
  nextDue: number | null;
  breached: number;
  unassigned: number;
};

/**
 * Open vulnerabilities grouped by the product whose update clears them, so
 * one item can be raised per fix instead of one per advisory. Vulnerabilities
 * with no identifiable product are counted in `ungrouped`.
 */
export async function listFixGroups() {
  await requireUser();
  const db = getDb();
  const now = Date.now();
  const policy = getSlaPolicy();
  const groups = db.all<FixGroup>(
    sql`WITH o AS (
          SELECT f.vulnerabilityId AS vid, f.assetId AS assetId, ${slaDueSql(policy)} AS due, ${exceptedSql(now)} AS excepted
          FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId WHERE f.state != 'fixed'
        )
        SELECT lower(v.product) AS fixKey, min(v.product) AS product, count(DISTINCT v.id) AS vulns,
          count(DISTINCT o.assetId) AS devices, max(v.severity) AS severity, max(v.kev) AS kev,
          min(CASE WHEN o.excepted = 0 THEN o.due END) AS nextDue,
          sum(CASE WHEN o.excepted = 0 AND o.due < ${now} THEN 1 ELSE 0 END) AS breached,
          count(DISTINCT CASE WHEN NOT ${ACTIVE_REMEDIATION} THEN v.id END) AS unassigned
        FROM o JOIN vulnerability v ON v.id = o.vid WHERE v.product IS NOT NULL
        GROUP BY lower(v.product) ORDER BY kev DESC, severity DESC, devices DESC, product`,
  );

  const names = db.all<{ fixKey: string; id: number; name: string }>(
    sql`SELECT lower(v.product) AS fixKey, v.id AS id, v.name AS name FROM vulnerability v
        WHERE v.product IS NOT NULL AND EXISTS (SELECT 1 FROM finding f WHERE f.vulnerabilityId = v.id AND f.state != 'fixed')
        ORDER BY v.kev DESC, v.severity DESC, v.name`,
  );
  const items = db.all<{ fixKey: string; id: number; ref: string; owner: string; status: string; jiraKey: string | null; jiraUrl: string | null; jiraStatus: string | null }>(
    sql`SELECT fixKey, id, ref, owner, status, jiraKey, jiraUrl, jiraStatus FROM remediation
        WHERE fixKey IS NOT NULL AND status IN ${ACTIVE_SQL} ORDER BY id`,
  );
  const itemByKey = new Map(items.map((i) => [i.fixKey, i]));

  return {
    groups: groups.map((g) => {
      const members = names.filter((n) => n.fixKey === g.fixKey);
      return {
        ...g,
        examples: members.slice(0, 3).map((m) => m.name),
        item: itemByKey.get(g.fixKey) ?? null,
        // Only worked out where there is something left to raise.
        suggestedOwner: g.unassigned > 0 ? resolveOwner(members.map((m) => m.id)).owner : null,
      };
    }),
    ungrouped:
      db.get<{ n: number }>(
        sql`SELECT count(*) AS n FROM vulnerability v WHERE v.product IS NULL
            AND EXISTS (SELECT 1 FROM finding f WHERE f.vulnerabilityId = v.id AND f.state != 'fixed')`,
      )?.n ?? 0,
    jiraLive: isJiraConfigured(),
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
  const items = db.all<RemediationRow>(
    sql`SELECT r.* FROM remediation r JOIN remediation_vuln rv ON rv.remediationId = r.id
        WHERE rv.vulnerabilityId = ${id} ORDER BY r.id DESC`,
  );
  const exceptionRows = db.all<ExceptionRow>(sql`${EXCEPTION_SELECT} WHERE e.vulnerabilityId = ${id} ORDER BY e.id DESC`);
  const kev = vuln.cves.length
    ? db.select().from(kevEntries).all().filter((k) => vuln.cves.includes(k.cve))
    : [];

  // Other open vulnerabilities the same update would clear and nobody is yet working on.
  const siblings = vuln.product
    ? (db.get<{ n: number }>(
        sql`SELECT count(*) AS n FROM vulnerability v WHERE lower(v.product) = ${fixKeyOf(vuln.product)} AND v.id != ${id}
            AND EXISTS (SELECT 1 FROM finding f WHERE f.vulnerabilityId = v.id AND f.state != 'fixed')
            AND NOT ${ACTIVE_REMEDIATION}`,
      )?.n ?? 0)
    : 0;

  const open = findings.filter((f) => f.state !== "fixed");
  const dueDates = open.filter((f) => !f.excepted && f.due != null).map((f) => f.due as number);
  return {
    vuln,
    findings,
    open,
    remediations: items,
    exceptions: exceptionRows,
    kev,
    siblings,
    suggestedOwner: resolveOwner([id]),
    earliestDue: dueDates.length ? Math.min(...dueDates) : null,
    jiraLive: isJiraConfigured(),
    now,
  };
}

export type RemediationListRow = {
  id: number;
  ref: string;
  title: string;
  owner: string;
  status: "open" | "in_progress" | "awaiting_scan" | "done" | "cancelled";
  dueAt: number | null;
  fixKey: string | null;
  auto: number;
  jiraKey: string | null;
  jiraUrl: string | null;
  jiraStatus: string | null;
  jiraDoneAt: number | null;
  verifiedAt: number | null;
  createdAt: number;
  vulnCount: number;
  severity: number | null;
  kev: number | null;
  devices: number;
};

export async function listRemediations() {
  await requireUser();
  const now = Date.now();
  return {
    rows: getDb().all<RemediationListRow>(
      sql`SELECT r.id AS id, r.ref AS ref, r.title AS title, r.owner AS owner, r.status AS status, r.dueAt AS dueAt,
            r.fixKey AS fixKey, r.auto AS auto, r.jiraKey AS jiraKey, r.jiraUrl AS jiraUrl, r.jiraStatus AS jiraStatus,
            r.jiraDoneAt AS jiraDoneAt, r.verifiedAt AS verifiedAt, r.createdAt AS createdAt,
            (SELECT count(*) FROM remediation_vuln rv WHERE rv.remediationId = r.id) AS vulnCount,
            (SELECT max(v.severity) FROM remediation_vuln rv JOIN vulnerability v ON v.id = rv.vulnerabilityId WHERE rv.remediationId = r.id) AS severity,
            (SELECT max(v.kev) FROM remediation_vuln rv JOIN vulnerability v ON v.id = rv.vulnerabilityId WHERE rv.remediationId = r.id) AS kev,
            (SELECT count(DISTINCT f.assetId) FROM remediation_vuln rv
               JOIN finding f ON f.vulnerabilityId = rv.vulnerabilityId AND f.state != 'fixed' AND NOT ${exceptedSql(now)}
               WHERE rv.remediationId = r.id) AS devices
          FROM remediation r
          ORDER BY CASE r.status WHEN 'awaiting_scan' THEN 0 WHEN 'open' THEN 1 WHEN 'in_progress' THEN 2 WHEN 'done' THEN 3 ELSE 4 END,
            r.dueAt, r.id DESC`,
    ),
    now,
  };
}

/** One remediation item with everything it covers and what is still open. */
export async function getRemediation(id: number) {
  await requireUser();
  const db = getDb();
  const item = db.select().from(remediations).where(eq(remediations.id, id)).get();
  if (!item) return null;
  const now = Date.now();
  const covered = db.all<{ id: number; name: string; severity: number; kev: number; cves: string; open: number; fixed: number }>(
    sql`SELECT v.id AS id, v.name AS name, v.severity AS severity, v.kev AS kev, v.cves AS cves,
          (SELECT count(*) FROM finding f WHERE f.vulnerabilityId = v.id AND f.state != 'fixed' AND NOT ${exceptedSql(now)}) AS open,
          (SELECT count(*) FROM finding f WHERE f.vulnerabilityId = v.id AND f.state = 'fixed') AS fixed
        FROM remediation_vuln rv JOIN vulnerability v ON v.id = rv.vulnerabilityId
        WHERE rv.remediationId = ${id} ORDER BY v.kev DESC, v.severity DESC, v.name`,
  );
  const devices = db.all<{ assetId: number; hostname: string; ip: string | null; criticality: string; vulns: number }>(
    sql`SELECT a.id AS assetId, a.hostname AS hostname, a.ip AS ip, a.criticality AS criticality, count(DISTINCT f.vulnerabilityId) AS vulns
        FROM remediation_vuln rv
        JOIN finding f ON f.vulnerabilityId = rv.vulnerabilityId AND f.state != 'fixed' AND NOT ${exceptedSql(now)}
        JOIN asset a ON a.id = f.assetId
        WHERE rv.remediationId = ${id} GROUP BY a.id ORDER BY vulns DESC, a.hostname`,
  );
  return {
    item,
    vulnerabilities: covered.map((v) => ({ ...v, cves: JSON.parse(v.cves || "[]") as string[] })),
    devices,
    jiraLive: isJiraConfigured(),
    scanner: activeScanner(),
    now,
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
      db.get<{ n: number }>(sql`SELECT count(*) AS n FROM remediation WHERE status IN ${ACTIVE_SQL}`)?.n ?? 0,
    exceptions:
      db.get<{ n: number }>(sql`SELECT count(*) AS n FROM exception WHERE revokedAt IS NULL AND expiresAt > ${now}`)?.n ?? 0,
  };
}
