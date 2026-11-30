import { eq } from "drizzle-orm";
import { beforeEach, describe, expect, it, vi } from "vitest";

// Alert handling end to end against an in-memory database: entity keys,
// suppression rules, bulk triage, grouping across tools and the context shown
// on an alert. The session is replaced with a fixed user whose role each test
// can change; tests/guards.test.ts covers that the checks are called.
const session = vi.hoisted(() => ({
  user: { id: "t", name: "Test Admin", email: "admin@example.com", role: "Admin" as "Admin" | "Viewer", isDev: true },
}));
vi.mock("@/server/auth/guard", () => ({
  requireUser: async () => session.user,
  requireAdmin: async () => session.user,
}));
vi.mock("@/server/auth/session", () => ({ getSessionUser: async () => session.user }));
// Opening an incident posts to Teams; that is not what these tests are about.
vi.mock("@/server/connectors/teams", () => ({ notify: async () => false }));
vi.mock("next/cache", () => ({ revalidatePath: () => undefined }));
vi.mock("next/navigation", () => ({
  redirect: (to: string) => {
    throw new Error(`REDIRECT:${to}`);
  },
}));

import { DAY_MS, dateInputValue } from "@/lib/format";
import {
  attachAlert,
  bulkAttachAlerts,
  bulkTriageAlerts,
  createAlertRule,
  promoteAlert,
  revokeAlertRule,
  triageAlert,
} from "@/server/actions/alerts";
import {
  applyAlertRule,
  entityKeyOf,
  relatedAlertsOf,
  upsertAlerts,
  type AlertInput,
  type AlertSource,
} from "@/server/connectors/alerts";
import {
  getAlert,
  getAlertContext,
  getAlertTabCounts,
  listAlertGroups,
  listAlertRules,
  listAlerts,
} from "@/server/data/alerts";
import { createTestDb, setDbForTests, type Db } from "@/server/db/client";
import {
  alertRules,
  alerts,
  assets,
  auditLog,
  findings,
  incidentEvents,
  incidents,
  postureItems,
  vulnerabilities,
} from "@/server/db/schema";
import { firstMatchingRule, ruleApplies, ruleState, type RuleLike } from "@/server/domain/alert-rules";
import { setSetting } from "@/server/settings";

let db: Db;
const NOW = new Date();
const daysFromNow = (days: number) => new Date(NOW.getTime() + days * DAY_MS);

beforeEach(() => {
  db = createTestDb();
  setDbForTests(db);
  session.user.role = "Admin";
});

function sync(source: AlertSource, items: (Partial<AlertInput> & { externalId: string; title: string })[], now = NOW) {
  upsertAlerts(
    db,
    source,
    items.map((item) => ({ kind: "alert", severity: 2, firstSeen: now, lastUpdated: now, ...item })),
    now,
  );
}

const alertBy = (externalId: string) => {
  const row = db.select().from(alerts).where(eq(alerts.externalId, externalId)).get();
  if (!row) throw new Error(`no alert ${externalId}`);
  return row;
};

function form(fields: Record<string, string | number>, ids: number[] = []) {
  const data = new FormData();
  for (const [key, value] of Object.entries(fields)) data.set(key, String(value));
  for (const id of ids) data.append("ids", String(id));
  return data;
}

function addRule(values: Partial<typeof alertRules.$inferInsert> = {}) {
  return db
    .insert(alertRules)
    .values({
      name: "Laptops offline",
      titleContains: "device offline",
      reason: "Laptops leave the network every evening",
      expiresAt: daysFromNow(30),
      createdAt: NOW,
      createdBy: "Test Admin",
      ...values,
    })
    .returning()
    .get();
}

const rule = (values: Partial<RuleLike> = {}): RuleLike => ({
  source: null,
  titleContains: "device offline",
  entityContains: null,
  maxSeverity: 2,
  expiresAt: daysFromNow(30),
  revokedAt: null,
  ...values,
});

describe("entity key", () => {
  it("normalises devices and users the same way across tools", () => {
    expect(entityKeyOf(null)).toBeNull();
    expect(entityKeyOf("   ")).toBeNull();
    expect(entityKeyOf("Sam.Reid@Harbourline.example")).toBe("sam.reid@harbourline.example");
    expect(entityKeyOf("HL-FS01.harbourline.example")).toBe("hl-fs01");
    expect(entityKeyOf("hl-fs01")).toBe("hl-fs01");
    expect(entityKeyOf("10.20.0.31")).toBe("10.20.0.31");
  });

  it("is stored when an alert arrives and refreshed when the source changes the entity", () => {
    sync("defender", [{ externalId: "d1", title: "Malware detected", entity: "HL-FS01.harbourline.example" }]);
    expect(alertBy("d1").entityKey).toBe("hl-fs01");
    sync("defender", [{ externalId: "d1", title: "Malware detected", entity: "HL-APP01" }]);
    expect(alertBy("d1").entityKey).toBe("hl-app01");
    sync("defender", [{ externalId: "d1", title: "Malware detected", entity: null }]);
    expect(alertBy("d1").entityKey).toBeNull();
  });
});

describe("suppression rule matching", () => {
  const alert = { source: "auvik", title: "Device Offline", entity: "HL-LT-014", severity: 2 };

  it("matches on title, source, entity and severity, ignoring case", () => {
    expect(ruleApplies(rule(), alert, NOW)).toBe(true);
    expect(ruleApplies(rule({ source: "auvik" }), alert, NOW)).toBe(true);
    expect(ruleApplies(rule({ source: "defender" }), alert, NOW)).toBe(false);
    expect(ruleApplies(rule({ entityContains: "hl-lt-" }), alert, NOW)).toBe(true);
    expect(ruleApplies(rule({ entityContains: "hl-ws-" }), alert, NOW)).toBe(false);
    expect(ruleApplies(rule({ entityContains: "hl-lt-" }), { ...alert, entity: null }, NOW)).toBe(false);
    expect(ruleApplies(rule({ titleContains: "rogue dhcp" }), alert, NOW)).toBe(false);
  });

  it("never covers an alert above the rule's severity ceiling", () => {
    expect(ruleApplies(rule(), { ...alert, severity: 3 }, NOW)).toBe(false);
    expect(ruleApplies(rule({ maxSeverity: 3 }), { ...alert, severity: 3 }, NOW)).toBe(true);
    expect(ruleApplies(rule({ maxSeverity: 3 }), { ...alert, severity: 4 }, NOW)).toBe(false);
  });

  it("stops applying once expired or revoked, and an empty pattern matches nothing", () => {
    expect(ruleState(rule(), NOW)).toBe("active");
    expect(ruleState(rule({ expiresAt: daysFromNow(-1) }), NOW)).toBe("expired");
    expect(ruleState(rule({ revokedAt: NOW }), NOW)).toBe("revoked");
    expect(ruleApplies(rule({ expiresAt: daysFromNow(-1) }), alert, NOW)).toBe(false);
    expect(ruleApplies(rule({ revokedAt: NOW }), alert, NOW)).toBe(false);
    expect(ruleApplies(rule({ titleContains: "  " }), alert, NOW)).toBe(false);
    expect(firstMatchingRule([rule({ source: "defender" }), rule()], alert, NOW)).toMatchObject({ source: null });
    expect(firstMatchingRule([rule({ source: "defender" })], alert, NOW)).toBeNull();
  });
});

describe("suppression rules during a sync", () => {
  it("closes a matching alert as it arrives and records which rule did it", () => {
    const r = addRule();
    sync("auvik", [
      { externalId: "a1", title: "Device offline", entity: "HL-LT-014" },
      { externalId: "a2", title: "Rogue DHCP server detected", entity: "DESKTOP-7KQ2M1F" },
    ]);
    const closed = alertBy("a1");
    expect(closed).toMatchObject({ triage: "closed", resolution: "benign", triagedBy: "rule", ruleId: r.id });
    expect(closed.notes).toBe('Closed by rule "Laptops offline": Laptops leave the network every evening');
    expect(alertBy("a2")).toMatchObject({ triage: "new", ruleId: null });

    // A later sync of the same alert neither reopens it nor counts it twice.
    sync("auvik", [{ externalId: "a1", title: "Device offline", entity: "HL-LT-014" }], daysFromNow(1));
    expect(alertBy("a1").triage).toBe("closed");
    expect(db.select().from(alertRules).get()).toMatchObject({ matchCount: 1 });
  });

  it("leaves alone anything above the ceiling, from another source, or already touched", async () => {
    sync("auvik", [{ externalId: "touched", title: "Device offline", entity: "HL-LT-020" }]);
    await triageAlert(null, form({ id: alertBy("touched").id, triage: "new", notes: "Asked the user about this one" }));

    addRule({ source: "auvik" });
    sync("auvik", [
      { externalId: "touched", title: "Device offline", entity: "HL-LT-020" },
      { externalId: "high", title: "Device offline", entity: "HL-CORE-SW01", severity: 3 },
    ]);
    sync("defender", [{ externalId: "other", title: "Device offline for 30 days", entity: "HL-LT-021" }]);

    expect(alertBy("touched")).toMatchObject({ triage: "new", notes: "Asked the user about this one", ruleId: null });
    expect(alertBy("high").triage).toBe("new");
    expect(alertBy("other").triage).toBe("new");
    expect(db.select().from(alertRules).get()?.matchCount).toBe(0);
  });

  it("ignores expired and revoked rules", () => {
    addRule({ expiresAt: daysFromNow(-1) });
    addRule({ revokedAt: NOW });
    sync("auvik", [{ externalId: "a1", title: "Device offline", entity: "HL-LT-014" }]);
    expect(alertBy("a1").triage).toBe("new");
  });

  it("can be applied to the alerts already in the queue", () => {
    sync("auvik", [
      { externalId: "a1", title: "Device offline", entity: "HL-LT-014" },
      { externalId: "a2", title: "Device offline", entity: "HL-LT-015" },
      { externalId: "a3", title: "High CPU", entity: "HL-LT-015" },
    ]);
    expect(applyAlertRule(db, addRule(), NOW)).toBe(2);
    expect(alertBy("a3").triage).toBe("new");
    expect(db.select().from(alertRules).get()).toMatchObject({ matchCount: 2 });
  });
});

describe("rule actions", () => {
  const ruleForm = (overrides: Record<string, string | number> = {}) =>
    form({
      name: "Laptops offline",
      source: "auvik",
      titleContains: "Device offline",
      entityContains: "",
      maxSeverity: 2,
      reason: "Laptops leave the network every evening",
      expiresAt: dateInputValue(daysFromNow(60)),
      ...overrides,
    });

  it("creates a rule, applies it straight away and writes an audit entry", async () => {
    sync("auvik", [
      { externalId: "a1", title: "Device offline", entity: "HL-LT-014" },
      { externalId: "a2", title: "Device offline", entity: "HL-FW01", severity: 4 },
    ]);
    const result = await createAlertRule(null, ruleForm());
    expect(result).toMatchObject({ ok: true });
    expect(result?.message).toContain("closed 1 alert already in the queue");
    expect(alertBy("a1").triage).toBe("closed");
    expect(alertBy("a2").triage).toBe("new");

    const saved = db.select().from(alertRules).get();
    expect(saved).toMatchObject({ source: "auvik", entityContains: null, maxSeverity: 2, createdBy: "Test Admin", matchCount: 1 });
    expect(db.select().from(auditLog).all().map((a) => a.action)).toContain("alert_rule.created");
  });

  it("defaults the severity ceiling to Medium when none is sent", async () => {
    const data = ruleForm();
    data.delete("maxSeverity");
    data.set("source", "");
    expect(await createAlertRule(null, data)).toMatchObject({ ok: true });
    expect(db.select().from(alertRules).get()).toMatchObject({ maxSeverity: 2, source: null });
  });

  it("refuses rules that are too broad, already expired, or longer than a year", async () => {
    expect(await createAlertRule(null, ruleForm({ titleContains: "de" }))).toMatchObject({ ok: false });
    expect(await createAlertRule(null, ruleForm({ reason: "" }))).toMatchObject({ ok: false });
    expect(await createAlertRule(null, ruleForm({ maxSeverity: 5 }))).toMatchObject({ ok: false });
    expect(await createAlertRule(null, ruleForm({ expiresAt: dateInputValue(daysFromNow(-2)) }))).toMatchObject({
      ok: false,
      message: "The expiry date must be in the future.",
    });
    expect(await createAlertRule(null, ruleForm({ expiresAt: dateInputValue(daysFromNow(400)) }))).toMatchObject({
      ok: false,
      message: "A rule can run for at most one year. Renew it when it expires.",
    });
    expect(db.select().from(alertRules).all()).toEqual([]);
  });

  it("revoking a rule stops it; alerts it closed stay closed", async () => {
    sync("auvik", [{ externalId: "a1", title: "Device offline", entity: "HL-LT-014" }]);
    await createAlertRule(null, ruleForm());
    const saved = db.select().from(alertRules).get();
    expect(await revokeAlertRule(null, form({ id: saved?.id ?? 0 }))).toMatchObject({ ok: true });
    expect(await revokeAlertRule(null, form({ id: saved?.id ?? 0 }))).toMatchObject({ ok: false });

    sync("auvik", [{ externalId: "a9", title: "Device offline", entity: "HL-LT-030" }]);
    expect(alertBy("a1").triage).toBe("closed");
    expect(alertBy("a9").triage).toBe("new");
  });

  it("is refused for a read-only user, and the refusal is audited", async () => {
    session.user.role = "Viewer";
    expect(await createAlertRule(null, ruleForm())).toEqual({ ok: false, message: "You have read-only access." });
    expect(await bulkTriageAlerts(null, form({ outcome: "benign" }, [1]))).toEqual({
      ok: false,
      message: "You have read-only access.",
    });
    expect(db.select().from(alertRules).all()).toEqual([]);
    expect(db.select().from(auditLog).all().map((a) => `${a.action} ${a.target}`)).toEqual([
      "action.denied alert_rule.create",
      "action.denied alert.bulk_triage",
    ]);
  });
});

describe("bulk triage", () => {
  beforeEach(() => {
    sync("auvik", [
      { externalId: "a1", title: "Device offline", entity: "HL-LT-014" },
      { externalId: "a2", title: "Device offline", entity: "HL-LT-015" },
      { externalId: "a3", title: "High CPU", entity: "HL-LT-016" },
    ]);
  });

  it("closes the selected alerts with one outcome and appends the note", async () => {
    const ids = [alertBy("a1").id, alertBy("a2").id];
    const result = await bulkTriageAlerts(null, form({ outcome: "false_positive", notes: "Sensor fault" }, ids));
    expect(result).toEqual({ ok: true, message: "2 alerts closed as false positive." });
    expect(alertBy("a1")).toMatchObject({ triage: "closed", resolution: "false_positive", notes: "Sensor fault", triagedBy: "Test Admin" });
    expect(alertBy("a3").triage).toBe("new");

    const entries = db.select().from(auditLog).all().filter((a) => a.action === "alert.bulk_triaged");
    expect(entries).toHaveLength(1);
    expect(entries[0].target).toBe("2 alerts");
  });

  it("marks alerts as investigating and assigns them to whoever did it", async () => {
    const id = alertBy("a3").id;
    await bulkTriageAlerts(null, form({ outcome: "investigating" }, [id]));
    expect(alertBy("a3")).toMatchObject({ triage: "investigating", assignee: "Test Admin", resolution: null, notes: null });
  });

  it("needs a selection, a valid outcome, and at most 200 alerts", async () => {
    expect(await bulkTriageAlerts(null, form({ outcome: "benign" }))).toEqual({
      ok: false,
      message: "Select at least one alert first.",
    });
    expect(await bulkTriageAlerts(null, form({ outcome: "delete" }, [1]))).toMatchObject({ ok: false });
    const tooMany = Array.from({ length: 201 }, (_, i) => i + 1);
    expect(await bulkTriageAlerts(null, form({ outcome: "benign" }, tooMany))).toEqual({
      ok: false,
      message: "Select 200 alerts or fewer at a time.",
    });
    expect(alertBy("a1").triage).toBe("new");
  });
});

describe("the same event reported by two tools", () => {
  beforeEach(() => {
    sync("defender", [{ externalId: "d1", title: "Possible ransomware activity", entity: "hl-fs01", severity: 4 }]);
    sync("auvik", [{ externalId: "a1", title: "Unusual outbound traffic", entity: "HL-FS01" }]);
    sync("azure", [{ externalId: "z1", title: "Old alert", entity: "HL-FS01.harbourline.example" }], daysFromNow(-20));
    sync("auvik", [{ externalId: "a2", title: "Device offline", entity: "HL-LT-014" }]);
  });

  it("finds related alerts by entity within 14 days either side, from any source", async () => {
    const related = relatedAlertsOf(db, alertBy("d1"));
    expect(related.map((r) => r.externalId)).toEqual(["a1"]);
    expect(relatedAlertsOf(db, { id: 1, entityKey: null, firstSeen: NOW })).toEqual([]);

    const data = await getAlert(alertBy("d1").id);
    expect(data?.related.map((r) => r.externalId)).toEqual(["a1"]);
    expect(data?.relatedWindowDays).toBe(14);
    expect(data?.rule).toBeNull();
  });

  it("groups open alerts by device or user and filters the queue by one", async () => {
    sync("auvik", [{ externalId: "a3", title: "No entity", entity: null }]);
    const { groups, unnamed } = await listAlertGroups();
    expect(unnamed).toBe(1);
    expect(groups[0]).toMatchObject({ key: "hl-fs01", total: 3, fresh: 3, severity: 4, sources: ["auvik", "azure", "defender"] });
    expect(groups.map((g) => g.key)).toEqual(["hl-fs01", "hl-lt-014"]);

    const filtered = await listAlerts({ triage: "all", entity: "HL-FS01" }, 1);
    expect(filtered.total).toBe(3);
    expect(filtered.rows.every((r) => r.entityKey === "hl-fs01")).toBe(true);
    expect((await listAlerts({ entity: "nobody" }, 1)).total).toBe(0);
    expect(await getAlertTabCounts()).toEqual({ new: 5, investigating: 0, closed: 0, rules: 0 });
  });

  it("opening an incident can bring the related alerts along", async () => {
    const primary = alertBy("d1");
    await expect(
      promoteAlert(null, form({ id: primary.id, title: "Ransomware on HL-FS01", type: "ransomware", severity: 4, includeRelated: "on" })),
    ).rejects.toThrow(/^REDIRECT:\/incidents\/\d+$/);

    const incident = db.select().from(incidents).get();
    expect(alertBy("d1")).toMatchObject({ incidentId: incident?.id, triage: "investigating" });
    expect(alertBy("a1")).toMatchObject({ incidentId: incident?.id, triage: "investigating", assignee: "Test Admin" });
    // Outside the window, and a different device: untouched.
    expect(alertBy("z1").incidentId).toBeNull();
    expect(alertBy("a2")).toMatchObject({ incidentId: null, triage: "new" });
    expect(db.select().from(incidentEvents).all().map((e) => e.note)).toContain("1 alert linked: Unusual outbound traffic");
  });

  it("opening an incident without the option links only the one alert", async () => {
    await expect(
      promoteAlert(null, form({ id: alertBy("d1").id, title: "Ransomware on HL-FS01", type: "ransomware", severity: 4 })),
    ).rejects.toThrow(/REDIRECT/);
    expect(alertBy("a1")).toMatchObject({ incidentId: null, triage: "new" });
  });

  it("links several alerts to an open incident, skipping ones that already belong to another", async () => {
    const make = (ref: string, status: "open" | "closed") =>
      db
        .insert(incidents)
        .values({ ref, title: ref, severity: 3, type: "malware", status, lead: "Test Admin", openedAt: NOW, playbookProgress: {} })
        .returning()
        .get();
    const open = make("INC-2026-001", "open");
    const other = make("INC-2026-002", "open");
    const closed = make("INC-2026-003", "closed");
    await attachAlert(null, form({ id: alertBy("a2").id, incidentId: other.id }));
    await triageAlert(null, form({ id: alertBy("z1").id, triage: "closed", resolution: "benign" }));

    const ids = ["d1", "a1", "z1", "a2"].map((x) => alertBy(x).id);
    expect(await bulkAttachAlerts(null, form({ incidentId: closed.id }, ids))).toMatchObject({ ok: false });
    expect(await bulkAttachAlerts(null, form({ incidentId: open.id }, ids))).toEqual({
      ok: true,
      message: "3 alerts linked to INC-2026-001. 1 already belonged to an incident.",
    });
    expect(alertBy("d1")).toMatchObject({ incidentId: open.id, triage: "investigating" });
    // A closed alert is linked for the record but stays closed.
    expect(alertBy("z1")).toMatchObject({ incidentId: open.id, triage: "closed" });
    expect(alertBy("a2").incidentId).toBe(other.id);
    expect(await bulkAttachAlerts(null, form({ incidentId: open.id }, ids))).toEqual({
      ok: false,
      message: "Those alerts are already part of an incident.",
    });
  });
});

describe("context on an alert", () => {
  it("describes a known device: coverage, open findings and other alerts", async () => {
    const asset = db
      .insert(assets)
      .values({
        key: "hl-fs01",
        hostname: "HL-FS01",
        type: "server",
        criticality: "high",
        owner: "Infrastructure",
        os: "Windows Server 2019",
        ip: "10.20.10.12",
        tenableId: "t-1",
        tenableSeenAt: NOW,
        auvikId: "v-1",
        auvikSeenAt: NOW,
      })
      .returning()
      .get();
    const vuln = (externalId: string, name: string, severity: number, kev: boolean) =>
      db.insert(vulnerabilities).values({ source: "tenable", externalId, name, severity, cves: [], kev, cvss: severity * 2 }).returning().get();
    const exploited = vuln("1", "Log4Shell", 4, true);
    const high = vuln("2", "OpenSSH race", 3, false);
    const fixed = vuln("3", "Old Chrome", 4, false);
    for (const [v, state] of [[exploited, "open"], [high, "reopened"], [fixed, "fixed"]] as const) {
      db.insert(findings).values({ vulnerabilityId: v.id, assetId: asset.id, state, firstSeen: NOW, lastSeen: NOW }).run();
    }
    sync("defender", [{ externalId: "d1", title: "Possible ransomware activity", entity: "hl-fs01.harbourline.example" }]);
    sync("auvik", [{ externalId: "a1", title: "Unusual outbound traffic", entity: "HL-FS01" }]);

    const context = await getAlertContext(alertBy("d1").id);
    expect(context).toMatchObject({
      kind: "device",
      key: "hl-fs01",
      asset: { hostname: "HL-FS01", criticality: "high", owner: "Infrastructure", os: "Windows Server 2019" },
      seenBy: ["Tenable", "Auvik"],
      gaps: ["No Defender agent"],
      openFindings: 2,
      exploited: 1,
      recentAlerts: 1,
    });
    expect(context.kind === "device" && context.worst.map((w) => w.name)).toEqual(["Log4Shell", "OpenSSH race"]);
    expect((await getAlert(alertBy("d1").id))?.asset?.id).toBe(asset.id);
  });

  it("flags an unscanned device, and expects no endpoint agent on network equipment", async () => {
    db.insert(assets).values({ key: "hl-sw-fl1", hostname: "HL-SW-FL1", type: "network", auvikId: "v-2", auvikSeenAt: NOW }).run();
    sync("auvik", [{ externalId: "a1", title: "Port flapping", entity: "HL-SW-FL1" }]);
    expect(await getAlertContext(alertBy("a1").id)).toMatchObject({ seenBy: ["Auvik"], gaps: ["Not scanned"], openFindings: 0, worst: [] });
  });

  it("says so when no tool knows the device", async () => {
    sync("auvik", [{ externalId: "a1", title: "Rogue DHCP server detected", entity: "DESKTOP-7KQ2M1F" }]);
    expect(await getAlertContext(alertBy("a1").id)).toMatchObject({ kind: "device", key: "desktop-7kq2m1f", asset: null, recentAlerts: 0 });
  });

  it("describes a user from Entra ID: MFA, roles, inactivity, guest status and risk", async () => {
    const upn = "Sam.Reid@harbourline.example";
    const item = (kind: string, externalId: string, detail: Record<string, unknown>) =>
      db
        .insert(postureItems)
        .values({ source: "entra", kind, externalId, title: "Sam Reid", severity: 2, resource: upn, detail: JSON.stringify(detail), firstSeen: NOW, lastSeen: NOW })
        .run();
    item("mfa_gap", "u1", { isAdmin: true });
    item("privileged_role", "ra1", { role: "User Administrator" });
    item("privileged_role", "ra2", { role: "Global Administrator" });
    item("stale_user", "u1", { daysInactive: 120 });
    item("guest_user", "u1", {});
    setSetting("reading.identity", { users: 100, at: NOW.getTime() });
    sync("entra", [{ externalId: "r1", kind: "risky_user", title: "Risky user: Sam Reid", entity: upn, severity: 3 }]);
    sync("defender", [{ externalId: "d1", title: "Suspicious inbox forwarding rule created", entity: upn.toUpperCase() }]);

    const context = await getAlertContext(alertBy("d1").id);
    expect(context).toMatchObject({
      kind: "user",
      entraSynced: true,
      mfaMissing: true,
      roles: ["Global Administrator", "User Administrator"],
      staleDays: 120,
      guest: true,
      risky: { title: "Risky user: Sam Reid", severity: 3 },
      recentAlerts: 1,
    });
    // On the risky-user alert itself the risk is not repeated back.
    expect(await getAlertContext(alertBy("r1").id)).toMatchObject({ kind: "user", risky: null });
  });

  it("has nothing to say about an unknown user or an alert with no entity", async () => {
    sync("defender", [
      { externalId: "d1", title: "Phishing email delivered", entity: "someone@elsewhere.example" },
      { externalId: "d2", title: "Tenant-wide policy change", entity: null },
    ]);
    expect(await getAlertContext(alertBy("d1").id)).toMatchObject({
      kind: "user",
      entraSynced: false,
      mfaMissing: false,
      roles: [],
      staleDays: null,
      guest: false,
      risky: null,
    });
    expect(await getAlertContext(alertBy("d2").id)).toEqual({ kind: "none" });
    expect(await getAlertContext(999_999)).toEqual({ kind: "none" });
  });
});

describe("rule list", () => {
  it("lists live rules first and shows which rule closed an alert", async () => {
    addRule({ name: "Expired", expiresAt: daysFromNow(-1) });
    addRule({ name: "Revoked", revokedAt: NOW });
    const live = addRule({ name: "Live" });
    sync("auvik", [{ externalId: "a1", title: "Device offline", entity: "HL-LT-014" }]);

    const { rules } = await listAlertRules();
    expect(rules.map((r) => [r.name, r.state])).toEqual([
      ["Live", "active"],
      ["Expired", "expired"],
      ["Revoked", "revoked"],
    ]);
    expect(rules[0].matchCount).toBe(1);
    expect((await getAlertTabCounts()).rules).toBe(1);
    expect((await getAlert(alertBy("a1").id))?.rule?.id).toBe(live.id);
  });
});
