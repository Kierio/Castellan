import { eq, sql } from "drizzle-orm";
import { beforeAll, describe, expect, it, vi } from "vitest";

vi.mock("@/server/auth/guard", () => {
  const user = { id: "t", name: "Test Admin", email: "test@example.com", role: "Admin", isDev: true };
  return { requireUser: async () => user, requireAdmin: async () => user };
});

import { recomputeKevFlags } from "@/server/connectors/kev";
import { forCover } from "@/server/connectors/teams";
import { applyTenable } from "@/server/connectors/tenable";
import { demoTenableAssets, demoTenableVulns } from "@/server/connectors/tenable/demo";
import { coverActive, DEFAULT_COVER } from "@/server/cover";
import { getMonthlyReport } from "@/server/data/report";
import { getRemediation, listFixGroups, listRemediations } from "@/server/data/vulns";
import { createTestDb, setDbForTests, type Db } from "@/server/db/client";
import {
  connectorState,
  kevEntries,
  notifications,
  remediationVulns,
  remediations,
  reportSnapshots,
  vulnerabilities,
  type OwnerRuleRow,
} from "@/server/db/schema";
import {
  createItem,
  DEFAULT_AUTO,
  matchOwnerRule,
  planAutoItems,
  previewAuto,
  remainingByItem,
  runRemediationAutomation,
  unassignedVulns,
} from "@/server/domain/remediation";
import { freezeDueReports, loadFrozenReport } from "@/server/reports/monthly";
import { setSetting } from "@/server/settings";
import { dispatchBreachNotifications, notifyConnectorOutcome } from "@/server/sync/notify";

const NOW = new Date(2026, 10, 29, 10, 0, 0);
const DAY = 86_400_000;

const rule = (partial: Partial<OwnerRuleRow>): OwnerRuleRow => ({
  id: 1, sort: 1, field: "asset_type", pattern: "server", owner: "Infrastructure", jiraAccountId: null, createdAt: NOW, createdBy: "t", ...partial,
});

describe("owner rules", () => {
  const devices = [
    { hostname: "HL-SQL01", type: "server" },
    { hostname: "HL-LT-001", type: "workstation" },
    { hostname: "HL-LT-002", type: "workstation" },
  ];
  it("gives the work to the first rule that matches, top to bottom", () => {
    const rules = [
      rule({ id: 1, field: "product", pattern: "*chrome*", owner: "Desktop" }),
      rule({ id: 2, field: "asset_type", pattern: "workstation", owner: "Service Desk" }),
      rule({ id: 3, field: "hostname", pattern: "HL-*", owner: "Everyone" }),
    ];
    expect(matchOwnerRule(rules, ["Google Chrome"], devices)?.owner).toBe("Desktop");
    expect(matchOwnerRule(rules, ["Mozilla Firefox"], devices)?.owner).toBe("Service Desk");
    expect(matchOwnerRule(rules.slice(2), [], devices)?.owner).toBe("Everyone");
  });
  it("needs a device rule to cover at least half the affected devices", () => {
    expect(matchOwnerRule([rule({})], [], devices)).toBeNull();
    expect(matchOwnerRule([rule({})], [], devices.slice(0, 2))?.owner).toBe("Infrastructure");
    expect(matchOwnerRule([rule({})], [], [])).toBeNull();
  });
});

describe("planning automatic items", () => {
  const unassigned = [
    { id: 1, name: "Chrome UAF", product: "Google Chrome", severity: 3, kev: 1 },
    { id: 2, name: "Chrome other", product: "Google Chrome", severity: 2, kev: 0 },
    { id: 3, name: "Windows Server 2012 SEoL", product: null, severity: 4, kev: 0 },
    { id: 4, name: "Zoom", product: "Zoom", severity: 2, kev: 0 },
  ];
  it("raises one item per product, covering every open vulnerability in it", () => {
    const plan = planAutoItems(unassigned, { kev: true, minSeverity: 4 });
    expect(plan).toEqual([
      { fixKey: "google chrome", title: "Update Google Chrome", vulnerabilityIds: [1, 2] },
      { fixKey: null, title: "Windows Server 2012 SEoL", vulnerabilityIds: [3] },
    ]);
  });
  it("respects the severity threshold and the exploited-list switch", () => {
    expect(planAutoItems(unassigned, { kev: false, minSeverity: 4 }).map((p) => p.title)).toEqual(["Windows Server 2012 SEoL"]);
    expect(planAutoItems(unassigned, { kev: true, minSeverity: 0 }).map((p) => p.title)).toEqual(["Update Google Chrome"]);
    expect(planAutoItems(unassigned, { kev: false, minSeverity: 0 })).toEqual([]);
  });
});

describe("remediation automation against the demo estate", () => {
  let db: Db;
  const itemsFor = (name: string) =>
    db.all<{ id: number; status: string }>(
      sql`SELECT r.id AS id, r.status AS status FROM remediation r JOIN remediation_vuln rv ON rv.remediationId = r.id
          JOIN vulnerability v ON v.id = rv.vulnerabilityId WHERE v.name LIKE ${`%${name}%`}`,
    );

  beforeAll(() => {
    db = createTestDb();
    setDbForTests(db);
    applyTenable({ assets: demoTenableAssets(), vulns: demoTenableVulns(NOW) }, NOW);
    db.insert(kevEntries).values([{ cve: "CVE-2021-44228" }, { cve: "CVE-2024-4671" }, { cve: "CVE-2023-27997" }]).run();
    recomputeKevFlags(db);
  });

  it("raises nothing until it is switched on, but can say what it would raise", async () => {
    const result = await runRemediationAutomation(NOW);
    expect(result.raised).toBe(0);
    expect(db.select().from(remediations).all()).toEqual([]);
    expect(previewAuto({ ...DEFAULT_AUTO, enabled: true }).items).toBeGreaterThan(3);
  });

  it("raises a capped batch with an owner, a deadline and a placeholder Jira issue", async () => {
    setSetting("remediation.auto", { ...DEFAULT_AUTO, enabled: true, maxPerRun: 3, defaultOwner: "IT Service Desk" });
    const first = await runRemediationAutomation(NOW);
    expect(first.raised).toBe(3);
    expect(first.waiting).toBeGreaterThan(0);
    const items = db.select().from(remediations).all();
    expect(items).toHaveLength(3);
    expect(items.every((i) => i.auto && i.owner === "IT Service Desk" && i.dueAt != null && i.jiraKey?.startsWith("DEMO-"))).toBe(true);
    // Exploited vulnerabilities go first.
    expect(itemsFor("Log4j")).toHaveLength(1);
  });

  it("keeps going on later runs without ever covering a vulnerability twice", async () => {
    setSetting("remediation.auto", { ...DEFAULT_AUTO, enabled: true, maxPerRun: 50 });
    const second = await runRemediationAutomation(NOW);
    expect(second.raised).toBeGreaterThan(0);
    expect(second.waiting).toBe(0);
    const third = await runRemediationAutomation(NOW);
    expect(third.raised).toBe(0);
    const doubled = db.all(
      sql`SELECT rv.vulnerabilityId FROM remediation_vuln rv JOIN remediation r ON r.id = rv.remediationId
          WHERE r.status IN ('open', 'in_progress', 'awaiting_scan') GROUP BY rv.vulnerabilityId HAVING count(*) > 1`,
    );
    expect(doubled).toEqual([]);
    // The two FortiOS advisories are one upgrade, so one item.
    const fortios = db.select().from(remediations).where(eq(remediations.fixKey, "fortinet fortios")).all();
    expect(fortios).toHaveLength(1);
    expect(db.select().from(remediationVulns).where(eq(remediationVulns.remediationId, fortios[0].id)).all()).toHaveLength(2);
  });

  it("does not accept Jira's word that something is fixed", async () => {
    const [chrome] = itemsFor("Google Chrome");
    db.update(remediations).set({ jiraStatus: "Done", jiraStatusCategory: "done" }).where(eq(remediations.id, chrome.id)).run();
    await runRemediationAutomation(NOW);
    const waiting = db.select().from(remediations).where(eq(remediations.id, chrome.id)).get()!;
    expect(waiting.status).toBe("awaiting_scan");
    expect(waiting.jiraDoneAt).not.toBeNull();
    expect(remainingByItem(NOW).get(chrome.id)?.devices).toBeGreaterThan(0);

    // Reopened in Jira: back to in progress.
    db.update(remediations).set({ jiraStatus: "In Progress", jiraStatusCategory: "indeterminate" }).where(eq(remediations.id, chrome.id)).run();
    await runRemediationAutomation(NOW);
    expect(db.select().from(remediations).where(eq(remediations.id, chrome.id)).get()).toMatchObject({ status: "in_progress", jiraDoneAt: null });
  });

  it("closes an item only when the scanner stops reporting it", async () => {
    const [chrome] = itemsFor("Google Chrome");
    const later = new Date(NOW.getTime() + DAY);
    db.run(
      sql`UPDATE finding SET state = 'fixed', fixedAt = ${later.getTime()} WHERE vulnerabilityId IN (SELECT vulnerabilityId FROM remediation_vuln WHERE remediationId = ${chrome.id})`,
    );
    const result = await runRemediationAutomation(later);
    expect(result.verified).toBeGreaterThanOrEqual(1);
    const closed = db.select().from(remediations).where(eq(remediations.id, chrome.id)).get()!;
    expect(closed.status).toBe("done");
    expect(closed.verifiedAt?.getTime()).toBe(later.getTime());
  });

  it("adds a newly found vulnerability to the live item for its product", async () => {
    const firefox = db.select().from(remediations).where(eq(remediations.fixKey, "mozilla firefox")).get()!;
    const before = db.select().from(remediationVulns).where(eq(remediationVulns.remediationId, firefox.id)).all().length;
    const fresh = db
      .insert(vulnerabilities)
      .values({ source: "tenable", externalId: "999001", name: "Mozilla Firefox < 140 Sandbox Escape", severity: 3, cves: [], product: "Mozilla Firefox" })
      .returning()
      .get();
    const assetId = db.get<{ id: number }>(sql`SELECT id FROM asset LIMIT 1`)!.id;
    db.run(sql`INSERT INTO finding (vulnerabilityId, assetId, port, protocol, state, firstSeen, lastSeen) VALUES (${fresh.id}, ${assetId}, 0, 'tcp', 'open', ${NOW.getTime()}, ${NOW.getTime()})`);

    const result = await runRemediationAutomation(NOW);
    expect(result.attached).toBe(1);
    expect(result.raised).toBe(0);
    expect(db.select().from(remediationVulns).where(eq(remediationVulns.remediationId, firefox.id)).all()).toHaveLength(before + 1);
    expect(unassignedVulns("mozilla firefox")).toEqual([]);
  });

  it("records each reminder once", async () => {
    const overdue = db.select().from(remediations).where(sql`${remediations.status} IN ('open', 'in_progress') AND ${remediations.dueAt} < ${NOW.getTime()}`).all();
    expect(overdue.length).toBeGreaterThan(0);
    expect(overdue.every((i) => i.remindedBreachAt != null)).toBe(true);
    const again = await runRemediationAutomation(NOW);
    expect(again.reminded).toBe(0);
  });

  it("leaves an item with nothing linked for a person to close", async () => {
    const orphan = createItem({ vulnerabilityIds: [], title: "Unlinked", owner: "x", createdBy: "t" }, NOW);
    await runRemediationAutomation(NOW);
    expect(db.select().from(remediations).where(eq(remediations.id, orphan.id)).get()?.status).toBe("open");
  });

  it("feeds the remediation and by-fix pages", async () => {
    const { rows } = await listRemediations();
    expect(rows.length).toBeGreaterThan(5);
    expect(rows.find((r) => r.status === "done")?.verifiedAt).not.toBeNull();
    const linked = rows.find((r) => r.vulnCount > 0 && r.devices > 0)!;
    const detail = await getRemediation(linked.id);
    expect(detail?.vulnerabilities.length).toBe(linked.vulnCount);
    expect(detail?.devices.length).toBe(linked.devices);
    expect(rows.find((r) => r.title === "Unlinked")).toMatchObject({ vulnCount: 0, devices: 0, severity: null });
    expect(await getRemediation(999_999)).toBeNull();

    const fixes = await listFixGroups();
    const fortios = fixes.groups.find((g) => g.fixKey === "fortinet fortios")!;
    expect(fortios).toMatchObject({ vulns: 2, kev: 1, unassigned: 0 });
    expect(fortios.item?.ref).toMatch(/^REM-/);
    expect(fixes.ungrouped).toBeGreaterThan(5);
  });
});

describe("deadline breach notifications", () => {
  let db: Db;
  beforeAll(() => {
    db = createTestDb();
    setDbForTests(db);
    applyTenable({ assets: demoTenableAssets(), vulns: demoTenableVulns(NOW) }, NOW);
  });
  const sent = () => db.select().from(notifications).where(eq(notifications.kind, "breach")).all();

  it("announces only fresh breaches, and marks the rest so they never flood the channel", async () => {
    await dispatchBreachNotifications(NOW);
    const first = sent();
    expect(first.length).toBeGreaterThan(0);
    expect(first.length).toBeLessThanOrEqual(6);
    expect(first[0].title).toMatch(/^Past its deadline: /);
    const marked = db.get<{ n: number }>(sql`SELECT count(*) AS n FROM vulnerability WHERE breachNotifiedAt IS NOT NULL`)!.n;
    expect(marked).toBeGreaterThan(first.length);

    await dispatchBreachNotifications(NOW);
    expect(sent().length).toBe(first.length);
  });

  it("announces a vulnerability again if it is fixed and then comes back", async () => {
    const v = db.get<{ id: number }>(sql`SELECT id FROM vulnerability WHERE breachNotifiedAt IS NOT NULL LIMIT 1`)!;
    db.run(sql`UPDATE finding SET state = 'fixed' WHERE vulnerabilityId = ${v.id}`);
    await dispatchBreachNotifications(NOW);
    expect(db.select().from(vulnerabilities).where(eq(vulnerabilities.id, v.id)).get()?.breachNotifiedAt).toBeNull();
  });

  it("stays quiet when switched off, but still keeps the markers", async () => {
    setSetting("notify", { breaches: false });
    db.run(sql`UPDATE vulnerability SET breachNotifiedAt = NULL`);
    const before = sent().length;
    await dispatchBreachNotifications(NOW);
    expect(sent().length).toBe(before);
    expect(db.get<{ n: number }>(sql`SELECT count(*) AS n FROM vulnerability WHERE breachNotifiedAt IS NOT NULL`)!.n).toBeGreaterThan(0);
    setSetting("notify", {});
  });
});

describe("connector failure notifications", () => {
  it("says so once when a source starts failing and once when it recovers", async () => {
    const db = createTestDb();
    setDbForTests(db);
    db.insert(connectorState).values({ id: "defender", mode: "live" }).run();
    const sent = () => db.select().from(notifications).where(eq(notifications.kind, "sync")).all().map((n) => n.title);

    await notifyConnectorOutcome("defender", false, "HTTP 401", NOW);
    await notifyConnectorOutcome("defender", false, "HTTP 401", NOW);
    expect(sent()).toEqual(["Microsoft Defender XDR sync is failing"]);
    await notifyConnectorOutcome("defender", true, "", NOW);
    await notifyConnectorOutcome("defender", true, "", NOW);
    expect(sent()).toEqual(["Microsoft Defender XDR sync is failing", "Microsoft Defender XDR sync has recovered"]);
  });
});

describe("cover mode", () => {
  const cover = { ...DEFAULT_COVER, enabled: true, deputy: "Sam Reid", from: "2026-12-01", until: "2026-12-05" };
  it("is in force from the first day to the end of the last, and never without a named deputy", () => {
    expect(coverActive(cover, new Date(2026, 10, 30, 23, 59))).toBe(false);
    expect(coverActive(cover, new Date(2026, 11, 1, 0, 0))).toBe(true);
    expect(coverActive(cover, new Date(2026, 11, 5, 23, 59))).toBe(true);
    expect(coverActive(cover, new Date(2026, 11, 6, 0, 0))).toBe(false);
    expect(coverActive({ ...cover, from: null, until: null }, NOW)).toBe(true);
    expect(coverActive({ ...cover, deputy: " " }, new Date(2026, 11, 2))).toBe(false);
    expect(coverActive({ ...cover, enabled: false }, new Date(2026, 11, 2))).toBe(false);
  });
  it("addresses notifications to the deputy while it is on", () => {
    const message = { kind: "alert", title: "High alert: x", text: "y" };
    expect(forCover(message, cover, new Date(2026, 11, 2)).title).toBe("For Sam Reid (covering): High alert: x");
    expect(forCover(message, cover, new Date(2026, 11, 2)).facts?.[0][0]).toBe("What to do");
    expect(forCover(message, cover, NOW)).toBe(message);
  });
});

describe("freezing the monthly report", () => {
  let db: Db;
  const december = new Date(2026, 11, 1, 8, 0, 0);
  beforeAll(() => {
    db = createTestDb();
    setDbForTests(db);
    applyTenable({ assets: demoTenableAssets(), vulns: demoTenableVulns(NOW) }, NOW);
  });

  it("does nothing for a month in which the app recorded no figures", async () => {
    expect(await freezeDueReports(december)).toBeNull();
    expect(db.select().from(reportSnapshots).all()).toEqual([]);
  });

  it("freezes last month once, announces it, and serves the frozen copy afterwards", async () => {
    db.run(sql`INSERT INTO metric_snapshot (day, key, value) VALUES ('2026-11-03', 'vuln.open.critical', 40), ('2026-11-29', 'vuln.open.critical', 28)`);
    expect(await freezeDueReports(december)).toBe("2026-11");
    expect(await freezeDueReports(december)).toBeNull();
    expect(db.select().from(notifications).where(eq(notifications.kind, "report")).all()).toHaveLength(1);

    const frozen = loadFrozenReport("2026-11")!;
    expect(frozen.report.vuln.critical).toEqual({ start: 40, end: 28 });
    const openAtFreeze = frozen.report.metrics["vuln.open.critical"];
    expect(openAtFreeze).toBeGreaterThan(0);

    // Later changes do not alter what was issued.
    db.run(sql`UPDATE finding SET state = 'fixed'`);
    vi.useFakeTimers({ now: new Date(2026, 11, 10, 9, 0, 0) });
    try {
      const view = await getMonthlyReport("2026-11");
      expect(view.frozenAt?.getTime()).toBe(december.getTime());
      expect(view.metrics["vuln.open.critical"]).toBe(openAtFreeze);
      expect(view.month).toMatchObject({ key: "2026-11", isCurrent: false, next: "2026-12" });
      // The month in progress is always live.
      const current = await getMonthlyReport(undefined);
      expect(current.frozenAt).toBeNull();
      expect(current.metrics["vuln.open.critical"]).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });
});
