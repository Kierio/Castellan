import { sql } from "drizzle-orm";
import { beforeAll, describe, expect, it } from "vitest";
import { applyAuvik } from "@/server/connectors/auvik";
import { applyDefender } from "@/server/connectors/defender";
import { demoHuntingDevices, demoIncidents, demoSecureScore } from "@/server/connectors/defender/demo";
import { recomputeKevFlags } from "@/server/connectors/kev";
import { applyTenable, tenable } from "@/server/connectors/tenable";
import { demoTenableAssets, demoTenableVulns } from "@/server/connectors/tenable/demo";
import { createTestDb, setDbForTests, type Db } from "@/server/db/client";
import { alerts, assets, exceptions, findings, kevEntries, vulnerabilities } from "@/server/db/schema";
import { DEFAULT_SLA, slaDueAt } from "@/server/domain/sla";
import { computeMetrics, exceptedSql, slaDueSql } from "@/server/metrics";

// End-to-end through a real (in-memory) SQLite database: demo payloads go in
// through the same mappers and writers that live data uses.

const NOW = new Date(2026, 10, 29, 10, 0, 0);
let db: Db;

beforeAll(() => {
  db = createTestDb();
  setDbForTests(db);
});

describe("Tenable sync", () => {
  it("loads assets, vulnerabilities and findings", () => {
    const summary = applyTenable({ assets: demoTenableAssets(), vulns: demoTenableVulns(NOW) }, NOW);
    expect(summary.assets).toBeGreaterThan(100);
    expect(summary.open).toBeGreaterThan(100);
    expect(summary.fixed).toBeGreaterThan(0);
    expect(db.select().from(vulnerabilities).all().length).toBeGreaterThan(25);
  });

  it("is idempotent and keeps the first-seen date when run again later", () => {
    const before = db.select().from(findings).all();
    const later = new Date(NOW.getTime() + 2 * 86_400_000);
    applyTenable({ assets: demoTenableAssets(), vulns: demoTenableVulns(later) }, later);
    const after = db.select().from(findings).all();
    expect(after.length).toBe(before.length);
    const firstSeenBefore = new Map(before.map((f) => [f.id, f.firstSeen.getTime()]));
    // The demo data's dates move with "today"; the SLA clock must not.
    expect(after.every((f) => f.firstSeen.getTime() <= (firstSeenBefore.get(f.id) as number))).toBe(true);
  });

  it("removes open findings that Tenable no longer reports", () => {
    const later = new Date(NOW.getTime() + 3 * 86_400_000);
    const vulns = demoTenableVulns(later).filter((v) => v.plugin?.id !== 900306);
    const summary = applyTenable({ assets: demoTenableAssets(), vulns }, later);
    expect(summary.removed).toBeGreaterThan(0);
    const smb = db.select().from(vulnerabilities).where(sql`${vulnerabilities.externalId} = '900306'`).get();
    expect(db.select().from(findings).where(sql`${findings.vulnerabilityId} = ${smb!.id} AND ${findings.state} != 'fixed'`).all()).toEqual([]);
  });
});

describe("KEV flags", () => {
  it("flags vulnerabilities whose CVE is on the list, and clears them when it is not", () => {
    db.insert(kevEntries).values({ cve: "CVE-2021-44228", dueDate: "2021-12-24", ransomware: true }).run();
    recomputeKevFlags(db);
    const log4j = db.select().from(vulnerabilities).where(sql`${vulnerabilities.externalId} = '900101'`).get()!;
    expect(log4j.kev).toBe(true);
    expect(log4j.kevRansomware).toBe(true);
    expect(db.select().from(vulnerabilities).where(sql`${vulnerabilities.kev} = 1`).all()).toHaveLength(1);

    db.delete(kevEntries).run();
    recomputeKevFlags(db);
    expect(db.select().from(vulnerabilities).where(sql`${vulnerabilities.kev} = 1`).all()).toHaveLength(0);
    db.insert(kevEntries).values({ cve: "CVE-2021-44228", dueDate: "2021-12-24", ransomware: true }).run();
    recomputeKevFlags(db);
  });
});

describe("SLA in SQL", () => {
  it("agrees with the TypeScript calculation for every open finding", () => {
    const rows = db.all<{ firstSeen: number; severity: number; kev: number; due: number | null }>(
      sql`SELECT f.firstSeen AS firstSeen, v.severity AS severity, v.kev AS kev, ${slaDueSql(DEFAULT_SLA)} AS due
          FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId WHERE f.state != 'fixed'`,
    );
    expect(rows.length).toBeGreaterThan(100);
    for (const row of rows) {
      const expected = slaDueAt(new Date(row.firstSeen), row.severity, row.kev === 1, DEFAULT_SLA);
      expect(row.due).toBe(expected ? expected.getTime() : null);
    }
    expect(rows.some((r) => r.kev === 1)).toBe(true);
  });

  it("stops counting a finding as overdue while an exception is live", () => {
    const t = NOW.getTime() + 4 * 86_400_000;
    const breachedBefore = computeMetrics(new Date(t))["vuln.sla_breached"];
    expect(breachedBefore).toBeGreaterThan(0);

    const log4j = db.select().from(vulnerabilities).where(sql`${vulnerabilities.externalId} = '900101'`).get()!;
    const covered = db.select().from(findings).where(sql`${findings.vulnerabilityId} = ${log4j.id} AND ${findings.state} != 'fixed'`).all().length;
    db.insert(exceptions)
      .values({
        vulnerabilityId: log4j.id,
        assetId: null,
        justification: "Vendor fix scheduled",
        approver: "IT Director",
        expiresAt: new Date(t + 30 * 86_400_000),
        createdAt: new Date(t),
        createdBy: "test",
      })
      .run();
    expect(computeMetrics(new Date(t))["vuln.sla_breached"]).toBe(breachedBefore - covered);

    // Once it expires the findings are overdue again.
    const afterExpiry = t + 31 * 86_400_000;
    const stillExcepted = db.get<{ n: number }>(
      sql`SELECT count(*) AS n FROM finding f WHERE f.vulnerabilityId = ${log4j.id} AND ${exceptedSql(afterExpiry)}`,
    );
    expect(stillExcepted?.n).toBe(0);
  });
});

describe("merging assets and alerts across sources", () => {
  it("joins Defender devices onto the assets Tenable already created", () => {
    const tenableOnly = db.select().from(assets).all().length;
    applyDefender({ incidents: demoIncidents(NOW), ...demoSecureScore(NOW), devices: demoHuntingDevices() }, NOW);
    const all = db.select().from(assets).all();
    const both = all.filter((a) => a.tenableId && a.defenderId);
    expect(both.length).toBeGreaterThan(80);
    // Defender knows a few machines Tenable does not, so the table grows a little, not a lot.
    expect(all.length).toBeGreaterThan(tenableOnly);
    expect(all.length).toBeLessThan(tenableOnly + 15);
  });

  it("keeps local triage when an alert is synced again", () => {
    const first = db.select().from(alerts).where(sql`${alerts.source} = 'defender' AND ${alerts.sourceStatus} = 'active'`).get()!;
    db.update(alerts).set({ triage: "investigating", notes: "Looking into it", assignee: "Me" }).where(sql`${alerts.id} = ${first.id}`).run();
    applyDefender({ incidents: demoIncidents(NOW), ...demoSecureScore(NOW), devices: null }, NOW);
    const again = db.select().from(alerts).where(sql`${alerts.id} = ${first.id}`).get()!;
    expect(again).toMatchObject({ triage: "investigating", notes: "Looking into it", assignee: "Me" });
  });

  it("closes untouched alerts that the source has resolved", () => {
    const resolved = db.select().from(alerts).where(sql`${alerts.source} = 'defender' AND ${alerts.sourceStatus} = 'resolved'`).all();
    expect(resolved.length).toBeGreaterThan(0);
    expect(resolved.every((a) => a.triage === "closed" && a.triagedBy === "sync")).toBe(true);
  });

  it("leaves the Defender device list alone when the hunting permission is missing", () => {
    const withAgent = db.select().from(assets).where(sql`${assets.defenderId} IS NOT NULL`).all().length;
    applyDefender({ incidents: [], ...demoSecureScore(NOW), devices: null }, NOW);
    expect(db.select().from(assets).where(sql`${assets.defenderId} IS NOT NULL`).all().length).toBe(withAgent);
  });

  it("shows devices only the network can see", () => {
    applyAuvik(
      {
        devices: [
          { id: "n1", attributes: { deviceName: "raspberrypi", deviceType: "unknown", ipAddresses: ["10.20.5.40"] } },
          { id: "n2", attributes: { deviceName: "HL-APP01", deviceType: "server", ipAddresses: ["10.20.10.14"] } },
        ],
        alerts: [],
      },
      NOW,
    );
    const pi = db.select().from(assets).where(sql`${assets.key} = 'raspberrypi'`).get()!;
    expect(pi).toMatchObject({ tenableId: null, defenderId: null, auvikId: "n1" });
    const app = db.select().from(assets).where(sql`${assets.key} = 'hl-app01'`).get()!;
    expect(app.auvikId).toBe("n2");
    expect(app.tenableId).not.toBeNull();
  });
});

describe("switching a connector from demo to live", () => {
  it("purges everything the connector wrote, and assets no other source knows", () => {
    tenable.purge!();
    expect(db.select().from(findings).all()).toEqual([]);
    expect(db.select().from(vulnerabilities).all()).toEqual([]);
    expect(db.select().from(exceptions).all()).toEqual([]);
    const remaining = db.select().from(assets).all();
    expect(remaining.length).toBeGreaterThan(0);
    expect(remaining.every((a) => a.tenableId === null)).toBe(true);
    expect(remaining.every((a) => a.defenderId || a.auvikId || a.azureId)).toBe(true);
  });
});
