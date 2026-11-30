import "server-only";
import { eq, sql, type SQL } from "drizzle-orm";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { requireUser } from "@/server/auth/guard";
import { activeScanner } from "@/server/connectors/scanner";
import { getDb } from "@/server/db/client";
import { alerts, assets, connectorState, postureItems } from "@/server/db/schema";
import { exceptedSql, getSlaPolicy, slaDueSql } from "@/server/metrics";
import { getSetting } from "@/server/settings";

export type AssetListRow = {
  id: number;
  hostname: string;
  ip: string | null;
  os: string | null;
  type: string;
  criticality: string;
  owner: string | null;
  /** ID in whichever vulnerability scanner is in use, with that scanner's name. */
  scannerId: string | null;
  scannerLabel: string;
  defenderId: string | null;
  auvikId: string | null;
  azureId: string | null;
  critical: number;
  high: number;
  openTotal: number;
};

const assetSelect = () => sql`SELECT a.id AS id, a.hostname AS hostname, a.ip AS ip, a.os AS os, a.type AS type,
  a.criticality AS criticality, a.owner AS owner, coalesce(a.tenableId, a.qualysId) AS scannerId,
  ${SOURCE_LABEL[activeScanner()]} AS scannerLabel, a.defenderId AS defenderId,
  a.auvikId AS auvikId, a.azureId AS azureId,
  (SELECT count(*) FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId WHERE f.assetId = a.id AND f.state != 'fixed' AND v.severity = 4) AS critical,
  (SELECT count(*) FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId WHERE f.assetId = a.id AND f.state != 'fixed' AND v.severity = 3) AS high,
  (SELECT count(*) FROM finding f WHERE f.assetId = a.id AND f.state != 'fixed') AS openTotal
  FROM asset a`;

export async function listAssets(filters: { q?: string; type?: string }, page: number, pageSize = 40) {
  await requireUser();
  const db = getDb();
  const where: SQL[] = [];
  if (filters.q) {
    const like = `%${filters.q}%`;
    where.push(sql`(a.hostname LIKE ${like} OR a.ip LIKE ${like} OR a.os LIKE ${like} OR a.owner LIKE ${like})`);
  }
  if (filters.type) where.push(sql`a.type = ${filters.type}`);
  const whereSql = where.length ? sql`WHERE ${sql.join(where, sql` AND `)}` : sql``;
  const total = db.get<{ n: number }>(sql`SELECT count(*) AS n FROM asset a ${whereSql}`)?.n ?? 0;
  const rows = db.all<AssetListRow>(
    sql`${assetSelect()} ${whereSql} ORDER BY critical DESC, high DESC, openTotal DESC, a.hostname LIMIT ${pageSize} OFFSET ${(page - 1) * pageSize}`,
  );
  return { rows, total, pageCount: Math.max(1, Math.ceil(total / pageSize)) };
}

/**
 * Devices one tool knows about and another does not. Only as good as the
 * sources: `caveats` lists any that are on demo data or failing.
 */
export async function getCoverageGaps() {
  await requireUser();
  const db = getDb();
  const states = db.select().from(connectorState).all();
  const scanner = activeScanner();
  const relevant = states.filter((s) => [scanner, "defender", "auvik", "azure"].includes(s.id));
  return {
    scanner: SOURCE_LABEL[scanner],
    notScanned: db.all<AssetListRow>(
      sql`${assetSelect()} WHERE a.tenableId IS NULL AND a.qualysId IS NULL ORDER BY a.type, a.hostname`,
    ),
    noEdr: db.all<AssetListRow>(
      sql`${assetSelect()} WHERE a.defenderId IS NULL AND a.type IN ('workstation', 'server', 'cloud') ORDER BY a.type, a.hostname`,
    ),
    networkOnly: db.all<AssetListRow>(
      sql`${assetSelect()} WHERE a.auvikId IS NOT NULL AND a.tenableId IS NULL AND a.qualysId IS NULL AND a.defenderId IS NULL AND a.azureId IS NULL ORDER BY a.hostname`,
    ),
    total: db.get<{ n: number }>(sql`SELECT count(*) AS n FROM asset`)?.n ?? 0,
    caveats: {
      demo: relevant.filter((s) => s.mode === "demo").map((s) => s.id),
      failing: relevant.filter((s) => s.lastStatus === "error").map((s) => s.id),
    },
  };
}

export async function getAsset(id: number) {
  await requireUser();
  const db = getDb();
  const asset = db.select().from(assets).where(eq(assets.id, id)).get();
  if (!asset) return null;
  const now = Date.now();
  const findings = db.all<{
    id: number;
    vulnerabilityId: number;
    name: string;
    severity: number;
    kev: number;
    port: number;
    protocol: string;
    firstSeen: number;
    due: number | null;
    excepted: number;
  }>(
    sql`SELECT f.id AS id, v.id AS vulnerabilityId, v.name AS name, v.severity AS severity, v.kev AS kev,
          f.port AS port, f.protocol AS protocol, f.firstSeen AS firstSeen,
          ${slaDueSql(getSlaPolicy())} AS due, ${exceptedSql(now)} AS excepted
        FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId
        WHERE f.assetId = ${id} AND f.state != 'fixed'
        ORDER BY v.kev DESC, v.severity DESC, f.firstSeen`,
  );
  const related = db
    .select()
    .from(alerts)
    .where(eq(alerts.entityKey, asset.key))
    .orderBy(sql`${alerts.firstSeen} DESC`)
    .limit(10)
    .all();
  return { asset, findings, alerts: related, scanner: SOURCE_LABEL[activeScanner()], now };
}

export async function getAzurePosture() {
  await requireUser();
  const db = getDb();
  const items = db
    .select()
    .from(postureItems)
    .where(sql`${postureItems.source} = 'azure' AND ${postureItems.kind} = 'recommendation'`)
    .orderBy(sql`${postureItems.severity} DESC, ${postureItems.title}`)
    .all();
  return {
    items: items.map((i) => ({
      ...i,
      detail: (i.detail ? JSON.parse(i.detail) : {}) as { count?: number; resources?: string[] },
    })),
    score: getSetting<{ current: number; max: number; at: number } | null>("reading.score.azure", null),
  };
}
