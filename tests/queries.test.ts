import { beforeAll, describe, expect, it, vi } from "vitest";

// Runs every page query against a database filled by the demo connectors, so
// a SQL mistake fails here instead of on a page. The session check is
// replaced with a fixed user; tests/guards.test.ts covers that it is called.
vi.mock("@/server/auth/guard", () => {
  const user = { id: "t", name: "Test Admin", email: "test@example.com", role: "Admin", isDev: true };
  return { requireUser: async () => user, requireAdmin: async () => user };
});

import { CONNECTORS } from "@/server/connectors/registry";
import { getAlert, listAlerts } from "@/server/data/alerts";
import { getAsset, getAzurePosture, getCoverageGaps, listAssets } from "@/server/data/assets";
import { getFramework, listFrameworks } from "@/server/data/compliance";
import { getDashboard } from "@/server/data/dashboard";
import { getIdentity } from "@/server/data/identity";
import { getIncident, listIncidents } from "@/server/data/incidents";
import { getMonthlyReport, parseMonth } from "@/server/data/report";
import { getRisk, listRisks } from "@/server/data/risks";
import { getAuditLog, getConnectorSettings, getPolicySettings, getSampleCounts } from "@/server/data/settings";
import { getShellStatus } from "@/server/data/shell";
import { getTaskBoard, getTaskHistory, listTaskTemplates } from "@/server/data/tasks";
import {
  getVulnerability,
  getVulnTabCounts,
  listExceptions,
  listRemediations,
  listVulnerabilities,
} from "@/server/data/vulns";
import { createTestDb, setDbForTests } from "@/server/db/client";
import { runSeeds } from "@/server/db/seed";
import { backfillDemoHistory, snapshotToday } from "@/server/metrics";

const NOW = new Date();

beforeAll(async () => {
  setDbForTests(createTestDb());
  runSeeds(NOW);
  for (const connector of CONNECTORS) {
    // KEV has no demo mode and would call the internet; Teams has no sync.
    if (!connector.sync || !connector.hasDemo) continue;
    // Only one vulnerability scanner is in use at a time; the other is switched off.
    if (connector.isEnabled && !connector.isEnabled()) continue;
    await connector.sync("demo", { now: NOW, cursor: {} });
    snapshotToday(NOW);
    backfillDemoHistory(connector.id, NOW);
  }
});

describe("page queries run against demo data", () => {
  it("shell and dashboard", async () => {
    const shell = await getShellStatus();
    expect(shell.counts.alerts).toBeGreaterThan(0);
    const d = await getDashboard();
    expect(d.metrics["vuln.open.critical"]).toBeGreaterThan(0);
    expect(d.trend.length).toBeGreaterThan(60);
    expect(d.alertDays).toHaveLength(14);
    expect(d.attention.length).toBeGreaterThan(0);
    expect(d.scoreM365?.max).toBeGreaterThan(0);
    expect(d.identity?.users).toBe(100);
  });

  it("vulnerabilities: list, filters, detail, remediation and exception lists", async () => {
    const all = await listVulnerabilities({}, 1);
    expect(all.total).toBeGreaterThan(25);
    expect(all.rows[0].severity).toBeGreaterThanOrEqual(all.rows[all.rows.length - 1].severity);

    const critical = await listVulnerabilities({ severity: "4" }, 1);
    expect(critical.rows.every((r) => r.severity === 4)).toBe(true);
    const breached = await listVulnerabilities({ sla: "breached" }, 1);
    expect(breached.rows.every((r) => r.breached > 0)).toBe(true);
    expect((await listVulnerabilities({ sla: "due_soon", unassigned: true, kev: true }, 1)).total).toBeGreaterThanOrEqual(0);
    const search = await listVulnerabilities({ q: "CVE-2021-44228" }, 1);
    expect(search.total).toBe(1);

    const detail = await getVulnerability(search.rows[0].id);
    expect(detail?.open.length).toBe(2);
    expect(detail?.earliestDue).not.toBeNull();
    expect(await getVulnerability(999_999)).toBeNull();

    expect((await listRemediations()).rows).toEqual([]);
    expect((await listExceptions()).rows).toEqual([]);
    expect(await getVulnTabCounts()).toEqual({ remediation: 0, exceptions: 0 });
  });

  it("alerts and incidents", async () => {
    const fresh = await listAlerts({}, 1);
    expect(fresh.counts.new).toBeGreaterThan(10);
    expect(fresh.rows.every((a) => a.triage === "new")).toBe(true);
    expect((await listAlerts({ triage: "all", source: "auvik", severity: "3plus", q: "DHCP" }, 1)).total).toBe(1);
    const alert = await getAlert(fresh.rows[0].id);
    expect(alert?.playbooks.length).toBe(6);

    const { incidents } = await listIncidents();
    expect(incidents).toHaveLength(1);
    const incident = await getIncident(incidents[0].id);
    expect(incident?.events.length).toBeGreaterThan(3);
    expect(incident?.playbook?.steps.length).toBe(10);
  });

  it("assets, coverage and identity", async () => {
    const assets = await listAssets({}, 1);
    expect(assets.total).toBeGreaterThan(130);
    expect((await listAssets({ q: "HL-DC", type: "server" }, 1)).total).toBe(2);
    const gaps = await getCoverageGaps();
    expect(gaps.networkOnly.map((a) => a.hostname)).toContain("raspberrypi");
    expect(gaps.noEdr.length).toBeGreaterThan(0);
    const asset = await getAsset(assets.rows[0].id);
    expect(asset?.findings.length).toBeGreaterThan(0);

    expect((await getAzurePosture()).items.length).toBe(18);
    const identity = await getIdentity();
    expect(identity.mfaGaps).toHaveLength(9);
    expect(identity.mfaGaps.filter((g) => g.detail.isAdmin)).toHaveLength(1);
    expect(identity.riskyUsers).toHaveLength(3);
    expect(identity.roles.length).toBeGreaterThan(5);
    expect(identity.scoreActions.length).toBeGreaterThan(5);
  });

  it("governance: risks, tasks and compliance", async () => {
    const risks = await listRisks();
    expect(risks.length).toBe(9);
    expect((await getRisk(risks[0].id))?.ref).toMatch(/^R-\d{3}$/);
    expect(await listRisks({ status: "closed" })).toEqual([]);

    const board = await getTaskBoard();
    expect(board.open.length).toBeGreaterThan(15);
    expect(await getTaskHistory()).toEqual([]);
    expect((await listTaskTemplates()).length).toBeGreaterThan(25);

    const frameworks = await listFrameworks();
    expect(frameworks.map((f) => [f.slug, f.total])).toEqual([
      ["cyber-essentials", 29],
      ["cis-v8-ig1", 56],
      ["iso-27001", 93],
      ["nist-csf-2", 22],
    ]);
    expect(frameworks.every((f) => f.percent === 0)).toBe(true);
    expect((await getFramework("iso-27001"))?.groups.map((g) => g.controls.length)).toEqual([37, 8, 14, 34]);
    expect(await getFramework("nope")).toBeNull();
  });

  it("monthly report, for this month and an empty earlier one", async () => {
    const report = await getMonthlyReport(undefined);
    expect(report.month.isCurrent).toBe(true);
    expect(report.vuln.slaTotal).toBeGreaterThan(100);
    expect(report.vuln.slaBreached).toBeLessThanOrEqual(report.vuln.slaTotal);
    expect(report.governance.frameworks).toHaveLength(4);
    expect(report.governance.topRisks.length).toBe(5);

    const old = await getMonthlyReport("2020-01");
    expect(old.month.label).toBe("January 2020");
    expect(old.vuln.newFindings).toBe(0);
    expect(old.posture.m365).toEqual({ start: null, end: null });
  });

  it("parses the report month and never offers a future one", () => {
    const now = new Date(2026, 10, 29);
    expect(parseMonth("2026-10", now)).toMatchObject({ key: "2026-10", previous: "2026-09", next: "2026-11", isCurrent: false });
    expect(parseMonth(undefined, now)).toMatchObject({ key: "2026-11", next: null, isCurrent: true });
    expect(parseMonth("garbage", now).key).toBe("2026-11");
    expect(parseMonth("2026-01", now).previous).toBe("2025-12");
  });

  it("settings", async () => {
    const settings = await getConnectorSettings();
    expect(settings.connectors).toHaveLength(9);
    expect(settings.connectors.find((c) => c.id === "qualys")?.mode).toBe("off");
    expect(settings.connectors.find((c) => c.id === "tenable")?.configured).toBe(false);
    expect((await getPolicySettings()).sla).toMatchObject({ critical: 7, high: 14 });
    expect((await getAuditLog(1)).pageCount).toBe(1);
    expect(await getSampleCounts()).toEqual({ risks: 9, incidents: 1 });
  });
});
