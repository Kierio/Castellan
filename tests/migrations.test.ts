import fs from "node:fs";
import path from "node:path";
import Database from "better-sqlite3";
import { describe, expect, it } from "vitest";
import { migrateSqlite } from "@/server/db/client";

// Upgrades must never lose what is already recorded. This builds a database
// as the first release left it, fills it, applies every later migration the
// same way the app does, and checks the records survived.

const folder = path.join(process.cwd(), "drizzle");
const journal = JSON.parse(fs.readFileSync(path.join(folder, "meta", "_journal.json"), "utf8")) as {
  entries: { tag: string; when: number }[];
};

function databaseAtFirstRelease() {
  const sqlite = new Database(":memory:");
  const first = journal.entries[0];
  const statements = fs.readFileSync(path.join(folder, `${first.tag}.sql`), "utf8").split("--> statement-breakpoint");
  for (const statement of statements) sqlite.exec(statement);
  // Tell the migrator the first migration is already applied.
  sqlite.exec(
    "CREATE TABLE __drizzle_migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, hash text NOT NULL, created_at numeric)",
  );
  sqlite.prepare("INSERT INTO __drizzle_migrations (hash, created_at) VALUES (?, ?)").run("first-release", first.when);
  sqlite.pragma("foreign_keys = ON");
  return sqlite;
}

describe("database upgrade from the first release", () => {
  it("keeps vulnerabilities, findings, remediation items, exceptions and alerts", () => {
    const sqlite = databaseAtFirstRelease();
    const t = 1_795_000_000_000;
    sqlite
      .prepare("INSERT INTO asset (id, key, hostname, type, criticality) VALUES (1, 'hl-app01', 'HL-APP01', 'server', 'high')")
      .run();
    sqlite
      .prepare(
        "INSERT INTO vulnerability (id, pluginId, name, severity, cvss, vpr, cves, exploitAvailable, kev, kevRansomware) VALUES (1, '900101', 'Log4Shell', 4, 10, 9.2, '[\"CVE-2021-44228\"]', 1, 1, 0), (2, '900110', 'Firefox', 4, 9.8, NULL, '[]', 0, 0, 0)",
      )
      .run();
    sqlite
      .prepare(
        "INSERT INTO finding (vulnerabilityId, assetId, port, protocol, state, firstSeen, lastSeen) VALUES (1, 1, 8443, 'tcp', 'open', ?, ?), (2, 1, 0, 'tcp', 'open', ?, ?)",
      )
      .run(t, t, t, t);
    sqlite
      .prepare(
        "INSERT INTO remediation (id, ref, vulnerabilityId, title, owner, status, jiraKey, createdAt, createdBy) VALUES (1, 'REM-0001', 1, 'Log4Shell', 'Infrastructure', 'in_progress', 'SEC-12', ?, 'Analyst')",
      )
      .run(t);
    sqlite
      .prepare(
        "INSERT INTO exception (vulnerabilityId, assetId, justification, approver, expiresAt, createdAt, createdBy) VALUES (2, 1, 'Legacy application', 'IT Director', ?, ?, 'Analyst')",
      )
      .run(t + 86_400_000, t);
    const insertAlert = sqlite.prepare(
      "INSERT INTO alert (source, externalId, kind, title, severity, entity, firstSeen, lastUpdated, triage, notes) VALUES (?, ?, 'alert', 'Example', 3, ?, ?, ?, 'investigating', 'my note')",
    );
    insertAlert.run("defender", "a1", "HL-FS01.harbourline.example", t, t);
    insertAlert.run("entra", "a2", "Sam.Reid@Harbourline.example", t, t);
    insertAlert.run("auvik", "a3", "10.20.0.31", t, t);

    migrateSqlite(sqlite);

    expect(sqlite.pragma("foreign_keys", { simple: true })).toBe(1);
    expect(sqlite.pragma("foreign_key_check")).toEqual([]);

    expect(sqlite.prepare("SELECT source, externalId, vendorScore FROM vulnerability ORDER BY id").all()).toEqual([
      { source: "tenable", externalId: "900101", vendorScore: 9.2 },
      { source: "tenable", externalId: "900110", vendorScore: null },
    ]);
    expect(sqlite.prepare("SELECT count(*) AS n FROM finding").get()).toEqual({ n: 2 });

    expect(sqlite.prepare("SELECT ref, title, owner, status, jiraKey, auto FROM remediation").all()).toEqual([
      { ref: "REM-0001", title: "Log4Shell", owner: "Infrastructure", status: "in_progress", jiraKey: "SEC-12", auto: 0 },
    ]);
    expect(sqlite.prepare("SELECT remediationId, vulnerabilityId FROM remediation_vuln").all()).toEqual([
      { remediationId: 1, vulnerabilityId: 1 },
    ]);
    expect(sqlite.prepare("SELECT vulnerabilityId, assetId, approver FROM exception").all()).toEqual([
      { vulnerabilityId: 2, assetId: 1, approver: "IT Director" },
    ]);
    expect(sqlite.prepare("SELECT entityKey, triage, notes FROM alert ORDER BY externalId").all()).toEqual([
      { entityKey: "hl-fs01", triage: "investigating", notes: "my note" },
      { entityKey: "sam.reid@harbourline.example", triage: "investigating", notes: "my note" },
      { entityKey: "10.20.0.31", triage: "investigating", notes: "my note" },
    ]);

    const columns = (table: string) =>
      (sqlite.prepare(`SELECT name FROM pragma_table_info('${table}')`).all() as { name: string }[]).map((c) => c.name);
    expect(columns("vulnerability")).not.toContain("pluginId");
    expect(columns("vulnerability")).not.toContain("vpr");
    expect(columns("remediation")).not.toContain("vulnerabilityId");
  });

  it("applies cleanly to an empty database", () => {
    const sqlite = new Database(":memory:");
    migrateSqlite(sqlite);
    expect(sqlite.prepare("SELECT count(*) AS n FROM __drizzle_migrations").get()).toEqual({ n: journal.entries.length });
  });
});
