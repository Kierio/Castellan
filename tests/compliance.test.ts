import { and, eq } from "drizzle-orm";
import { beforeAll, describe, expect, it, vi } from "vitest";

// Compliance: topic suggestions, live measures, drift, the evidence log and
// copying an answer to related controls. The session check is replaced with
// a fixed user; tests/guards.test.ts covers that it is called.
vi.mock("@/server/auth/guard", () => {
  const user = { id: "t", name: "Test Admin", email: "test@example.com", role: "Admin", isDev: true };
  return { requireUser: async () => user, requireAdmin: async () => user };
});

import { getControl, getFramework, getTopicMatrix, listFrameworks } from "@/server/data/compliance";
import { createTestDb, setDbForTests, type Db } from "@/server/db/client";
import {
  assets,
  controlEvidence,
  controls,
  exceptions,
  findings,
  policyDocs,
  suppliers,
  taskInstances,
  taskTemplates,
  vulnerabilities,
} from "@/server/db/schema";
import { runSeeds } from "@/server/db/seed";
import { FRAMEWORK_SEEDS } from "@/server/db/seed/frameworks";
import { suggestTheme, THEME_KEYS } from "@/server/db/seed/themes";
import { isDrifting, measureState, weakestStatus } from "@/server/domain/compliance";
import {
  copyControlToRelated,
  listDriftingControls,
  monthKey,
  recordMeasureEvidence,
  recordTaskEvidence,
  removeTaskEvidence,
} from "@/server/domain/control-evidence";
import { getMeasure, MEASURE_KEYS, MEASURES } from "@/server/domain/measures";
import { ensureTaskInstances } from "@/server/domain/task-instances";
import { setSetting } from "@/server/settings";

const NOW = new Date(2026, 10, 30, 10, 0, 0);
const DAY = 86_400_000;

function freshDb(): Db {
  const db = createTestDb();
  setDbForTests(db);
  runSeeds(NOW);
  return db;
}

const control = (db: Db, slug: string, ref: string) => {
  const row = db
    .select()
    .from(controls)
    .where(and(eq(controls.frameworkSlug, slug), eq(controls.ref, ref)))
    .get();
  if (!row) throw new Error(`no control ${slug} ${ref}`);
  return row;
};

const read = (db: Db, key: string, now = NOW) => {
  const measure = getMeasure(key);
  if (!measure) throw new Error(`no measure ${key}`);
  return measure.evaluate(db, now);
};

describe("topic suggestions", () => {
  it("puts well-known controls under the expected topic", () => {
    const expected: [string, string, string][] = [
      ["cyber-essentials", "CE-FW-3", "firewalls_network"], // mentions MFA, but it is a firewall control
      ["cyber-essentials", "CE-AC-4", "mfa"],
      ["cyber-essentials", "CE-AC-5", "privileged_access"],
      ["cyber-essentials", "CE-SU-4", "patching"],
      ["cyber-essentials", "CE-MP-2", "malware_protection"], // "kept up to date" is not patching here
      ["cyber-essentials", "CE-SC-2", "secure_configuration"],
      ["cis-v8-ig1", "1.1", "asset_inventory"],
      ["cis-v8-ig1", "3.2", "data_protection_encryption"], // a data inventory, not an asset one
      ["cis-v8-ig1", "5.1", "access_control"],
      ["cis-v8-ig1", "5.4", "privileged_access"],
      ["cis-v8-ig1", "6.5", "mfa"],
      ["cis-v8-ig1", "7.1", "vulnerability_management"],
      ["cis-v8-ig1", "7.3", "patching"],
      ["cis-v8-ig1", "11.1", "backup_recovery"],
      ["cis-v8-ig1", "14.3", "awareness_training"], // training about authentication
      ["cis-v8-ig1", "15.1", "supplier_management"],
      ["iso-27001", "A.5.11", "hr_security"],
      ["iso-27001", "A.5.23", "supplier_management"],
      ["iso-27001", "A.7.10", "physical_security"],
      ["iso-27001", "A.8.4", "secure_development"],
      ["iso-27001", "A.8.8", "vulnerability_management"],
      ["iso-27001", "A.8.13", "backup_recovery"],
      ["iso-27001", "A.8.22", "firewalls_network"],
      ["nist-csf-2", "GV.SC", "supplier_management"],
      ["nist-csf-2", "ID.RA", "risk_management"],
      ["nist-csf-2", "PR.AA", "access_control"],
      ["nist-csf-2", "RC.RP", "business_continuity"],
    ];
    for (const [slug, ref, theme] of expected) {
      const fw = FRAMEWORK_SEEDS.find((f) => f.slug === slug);
      const group = fw?.groups.find((g) => g.controls.some(([r]) => r === ref));
      const title = group?.controls.find(([r]) => r === ref)?.[1];
      expect(suggestTheme(title as string, group?.name as string, slug, ref), `${slug} ${ref}`).toBe(theme);
    }
  });

  it("only suggests topics from the list, and leaves very few controls without one", () => {
    const without: Record<string, number> = {};
    for (const fw of FRAMEWORK_SEEDS) {
      without[fw.slug] = 0;
      for (const group of fw.groups) {
        for (const [ref, title] of group.controls) {
          const theme = suggestTheme(title, group.name, fw.slug, ref);
          if (theme === null) without[fw.slug]++;
          else expect(THEME_KEYS).toContain(theme);
        }
      }
    }
    expect(without).toEqual({ "cyber-essentials": 0, "cis-v8-ig1": 0, "iso-27001": 0, "nist-csf-2": 1 });
  });

  it("is applied once, so a topic or link you clear stays cleared", () => {
    const db = freshDb();
    const mfa = control(db, "cyber-essentials", "CE-AC-4");
    expect(mfa).toMatchObject({ theme: "mfa", measure: "mfa_registered" });
    const task = db.select().from(taskTemplates).where(eq(taskTemplates.id, mfa.taskTemplateId as number)).get();
    expect(task?.slug).toBe("m-mfa");
    // Nothing the analyst recorded is touched by the suggestion pass.
    expect(mfa).toMatchObject({ status: "not_started", owner: null, evidence: null });

    db.update(controls).set({ theme: null, measure: null, taskTemplateId: null }).where(eq(controls.id, mfa.id)).run();
    runSeeds(NOW);
    expect(control(db, "cyber-essentials", "CE-AC-4")).toMatchObject({ theme: null, measure: null, taskTemplateId: null });
  });

  it("every starting measure link points at a measure that exists", () => {
    const db = freshDb();
    const linked = db.select().from(controls).all().filter((c) => c.measure);
    expect(linked.length).toBeGreaterThan(30);
    for (const c of linked) expect(MEASURE_KEYS, `${c.frameworkSlug} ${c.ref}`).toContain(c.measure);
  });
});

describe("live measures", () => {
  let db: Db;
  beforeAll(() => {
    db = freshDb();
  });

  it("report no data, not a pass, before anything has synced", () => {
    for (const key of ["mfa_registered", "admin_mfa", "patch_sla_high_critical", "kev_open", "edr_coverage", "scanner_coverage", "unmanaged_devices", "secure_score", "global_admins", "stale_accounts", "supplier_reviews_current", "policy_reviews_current"]) {
      expect(read(db, key), key).toMatchObject({ value: null, met: null, display: "No data" });
    }
    expect(MEASURES.every((m) => m.label && m.description && m.targetLabel)).toBe(true);
    expect(new Set(MEASURE_KEYS).size).toBe(MEASURE_KEYS.length);
  });

  it("read identity figures from the last Entra sync", () => {
    setSetting("reading.identity", { users: 100, mfaRegistered: 91, globalAdmins: 3, riskLicensed: true, at: NOW.getTime() });
    expect(read(db, "mfa_registered")).toMatchObject({ value: 91, display: "91%", met: false });
    expect(read(db, "global_admins")).toMatchObject({ value: 3, met: true });
    expect(read(db, "admin_mfa")).toMatchObject({ value: 0, met: true });
    expect(read(db, "stale_accounts")).toMatchObject({ value: 0, met: true });

    db.run(
      `INSERT INTO posture_item (source, kind, externalId, title, severity, detail, firstSeen, lastSeen) VALUES
        ('entra', 'mfa_gap', 'u1', 'Admin One', 4, '{"isAdmin":true}', 1, 1),
        ('entra', 'mfa_gap', 'u2', 'User Two', 2, '{"isAdmin":false}', 1, 1),
        ('entra', 'stale_user', 'u3', 'Old Account', 2, NULL, 1, 1)`,
    );
    expect(read(db, "admin_mfa")).toMatchObject({ value: 1, met: false });
    expect(read(db, "stale_accounts")).toMatchObject({ value: 1, met: false });

    setSetting("reading.score.m365", { current: 402, max: 643, at: NOW.getTime() });
    expect(read(db, "secure_score")).toMatchObject({ value: 62.5, met: null });
  });

  it("measure coverage across workstations and servers only", () => {
    const seen = NOW;
    db.insert(assets)
      .values([
        { key: "srv1", hostname: "SRV1", type: "server", tenableSeenAt: seen, defenderSeenAt: seen },
        { key: "srv2", hostname: "SRV2", type: "server", qualysSeenAt: seen },
        { key: "lt1", hostname: "LT1", type: "workstation", defenderSeenAt: seen },
        { key: "vm1", hostname: "vm1", type: "cloud", azureSeenAt: seen },
        // Network kit cannot carry an agent, so it does not count against coverage.
        { key: "sw1", hostname: "SW1", type: "network", auvikSeenAt: seen, tenableSeenAt: seen },
        { key: "pi", hostname: "raspberrypi", type: "other", auvikSeenAt: seen },
      ])
      .run();
    expect(read(db, "edr_coverage")).toMatchObject({ value: 50, met: false });
    expect(read(db, "scanner_coverage")).toMatchObject({ value: 50, met: false });
    expect(read(db, "unmanaged_devices")).toMatchObject({ value: 1, met: false });
  });

  it("measure patching against the deadline, leaving out approved exceptions", () => {
    const asset = db.select().from(assets).where(eq(assets.key, "srv1")).get();
    const insert = (externalId: string, severity: number, kev: boolean) =>
      db
        .insert(vulnerabilities)
        .values({ source: "tenable", externalId, name: `Vulnerability ${externalId}`, severity, cves: [], kev })
        .returning({ id: vulnerabilities.id })
        .get().id;
    const late = insert("1", 4, true); // critical, 30 days old: past the 7-day deadline
    const fresh = insert("2", 3, false); // high, 1 day old: inside 14 days
    const medium = insert("3", 2, false); // not counted by this measure
    const at = (days: number) => new Date(NOW.getTime() - days * DAY);
    db.insert(findings)
      .values([
        { vulnerabilityId: late, assetId: asset?.id as number, state: "open", firstSeen: at(30), lastSeen: NOW },
        { vulnerabilityId: fresh, assetId: asset?.id as number, state: "open", firstSeen: at(1), lastSeen: NOW },
        { vulnerabilityId: medium, assetId: asset?.id as number, state: "open", firstSeen: at(200), lastSeen: NOW },
      ])
      .run();
    expect(read(db, "patch_sla_high_critical")).toMatchObject({ value: 50, met: false });
    expect(read(db, "kev_open")).toMatchObject({ value: 1, met: false });

    db.insert(exceptions)
      .values({
        vulnerabilityId: late,
        justification: "Legacy system",
        approver: "IT Director",
        expiresAt: new Date(NOW.getTime() + 30 * DAY),
        createdAt: NOW,
        createdBy: "Test",
      })
      .run();
    expect(read(db, "patch_sla_high_critical")).toMatchObject({ value: 100, met: true });

    db.update(findings).set({ state: "fixed", fixedAt: NOW }).where(eq(findings.vulnerabilityId, late)).run();
    expect(read(db, "kev_open")).toMatchObject({ value: 0, met: true });
  });

  it("measure the governance registers", () => {
    // Nine sample risks, all with review dates in the future.
    expect(read(db, "risk_reviews_current")).toMatchObject({ value: 0, met: true });
    expect(read(db, "risk_reviews_current", new Date(NOW.getTime() + 400 * DAY))).toMatchObject({ value: 9, met: false });
    // The sample incident was closed with lessons recorded.
    expect(read(db, "incidents_lessons")).toMatchObject({ value: 100, met: true });

    const base = { owner: "IT", createdAt: NOW, updatedAt: NOW };
    db.insert(suppliers)
      .values([
        { ...base, name: "Payroll Co", service: "Payroll", nextReviewAt: new Date(NOW.getTime() - DAY) },
        { ...base, name: "Hosting Co", service: "Hosting", nextReviewAt: new Date(NOW.getTime() + 90 * DAY) },
        { ...base, name: "Old Co", service: "Ended", status: "ended", nextReviewAt: new Date(NOW.getTime() - 900 * DAY) },
      ])
      .run();
    expect(read(db, "supplier_reviews_current")).toMatchObject({ value: 1, met: false });

    db.insert(policyDocs)
      .values([
        { ...base, title: "Information Security Policy", status: "approved", nextReviewAt: new Date(NOW.getTime() + 30 * DAY) },
        { ...base, title: "Draft policy", status: "draft", nextReviewAt: new Date(NOW.getTime() - 30 * DAY) },
      ])
      .run();
    expect(read(db, "policy_reviews_current")).toMatchObject({ value: 0, met: true });
  });

  it("measure recurring tasks done on time", () => {
    ensureTaskInstances(new Date(NOW.getTime() - 40 * DAY));
    const due = db.select().from(taskInstances).all().filter((i) => i.dueAt.getTime() < NOW.getTime());
    expect(due.length).toBeGreaterThan(5);
    expect(read(db, "tasks_on_time")).toMatchObject({ value: 0, met: false });
    for (const i of due) {
      db.update(taskInstances)
        .set({ completedAt: new Date(i.dueAt.getTime() - 3_600_000), completedBy: "Test" })
        .where(eq(taskInstances.id, i.id))
        .run();
    }
    expect(read(db, "tasks_on_time")).toMatchObject({ value: 100, met: true });
  });
});

describe("drift between the recorded status and the live measure", () => {
  it("only flags a control recorded as in place whose measure is not met", () => {
    expect(isDrifting("implemented", false)).toBe(true);
    expect(isDrifting("implemented", true)).toBe(false);
    expect(isDrifting("implemented", null)).toBe(false); // no data contradicts nothing
    expect(isDrifting("partial", false)).toBe(false);
    expect(measureState(undefined)).toBe("no_data");
    expect(weakestStatus(["implemented", "partial", "not_applicable"])).toBe("partial");
    expect(weakestStatus([])).toBeNull();
  });

  it("shows on the overview, the framework and the control", async () => {
    const db = freshDb();
    setSetting("reading.identity", { users: 100, mfaRegistered: 91, globalAdmins: 3 });
    const mfa = control(db, "cyber-essentials", "CE-AC-4");
    expect((await listFrameworks()).map((f) => f.drifting)).toEqual([0, 0, 0, 0]);

    db.update(controls).set({ status: "implemented" }).where(eq(controls.id, mfa.id)).run();
    const overview = await listFrameworks();
    expect(overview.find((f) => f.slug === "cyber-essentials")?.drifting).toBe(1);
    expect(overview.find((f) => f.slug === "cis-v8-ig1")?.drifting).toBe(0);

    expect(listDriftingControls(NOW)).toEqual([
      expect.objectContaining({ ref: "CE-AC-4", measure: "MFA registered", href: `/compliance/cyber-essentials/${mfa.id}` }),
    ]);

    const framework = await getFramework("cyber-essentials");
    expect(framework?.driftingIds).toEqual([mfa.id]);
    expect(framework?.readings.mfa_registered).toMatchObject({ met: false, display: "91%" });

    const detail = await getControl("cyber-essentials", mfa.id);
    expect(detail?.drifting).toBe(true);
    expect(detail?.measure?.key).toBe("mfa_registered");
    expect(detail?.task?.slug).toBe("m-mfa");
    expect(detail?.options.measures.length).toBe(MEASURES.length);

    // The control is only reachable under its own framework.
    expect(await getControl("iso-27001", mfa.id)).toBeNull();
    expect(await getControl("cyber-essentials", 999_999)).toBeNull();
    expect(await getControl("nope", mfa.id)).toBeNull();
  });
});

describe("evidence log", () => {
  it("records a task completion against every linked control, and removes it on reopen", () => {
    const db = freshDb();
    ensureTaskInstances(NOW);
    const template = db.select().from(taskTemplates).where(eq(taskTemplates.slug, "m-mfa")).get();
    const instance = db.select().from(taskInstances).where(eq(taskInstances.templateId, template?.id as number)).get();
    const id = instance?.id as number;
    const linked = db.select().from(controls).where(eq(controls.taskTemplateId, template?.id as number)).all();
    expect(linked.map((c) => `${c.frameworkSlug} ${c.ref}`).sort()).toEqual([
      "cis-v8-ig1 6.3",
      "cis-v8-ig1 6.4",
      "cis-v8-ig1 6.5",
      "cyber-essentials CE-AC-4",
      "iso-27001 A.8.5",
    ]);

    // Not completed yet: nothing to record.
    expect(recordTaskEvidence(id)).toBe(0);

    db.update(taskInstances)
      .set({ completedAt: NOW, completedBy: "Sam Reid", notes: "Three people chased" })
      .where(eq(taskInstances.id, id))
      .run();
    expect(recordTaskEvidence(id)).toBe(5);
    expect(recordTaskEvidence(id)).toBe(5); // repeated call replaces, never duplicates
    const entries = db.select().from(controlEvidence).all();
    expect(entries).toHaveLength(5);
    expect(entries[0]).toMatchObject({ kind: "task", ref: String(id), createdBy: "Sam Reid" });
    expect(entries[0].summary).toContain("Close MFA registration gaps");
    expect(entries[0].summary).toContain(instance?.periodKey);
    expect(entries[0].summary).toContain("Three people chased");

    expect(removeTaskEvidence(id)).toBe(5);
    expect(db.select().from(controlEvidence).all()).toEqual([]);
  });

  it("records one measure reading per control per month, skipping measures with no data", async () => {
    const db = freshDb();
    // On a new database only the risk register and the sample incident have data.
    const first = recordMeasureEvidence(NOW);
    expect(first.added).toBe(3);
    expect(recordMeasureEvidence(NOW).added).toBe(0);

    const mfa = control(db, "cyber-essentials", "CE-AC-4");
    const mine = () => db.select().from(controlEvidence).where(eq(controlEvidence.controlId, mfa.id)).all();
    expect(mine()).toEqual([]);

    // Once Entra has synced, the same month picks the reading up.
    setSetting("reading.identity", { users: 100, mfaRegistered: 91, globalAdmins: 3 });
    expect(recordMeasureEvidence(new Date(NOW.getTime() + 3_600_000)).added).toBeGreaterThan(5);
    expect(mine()).toHaveLength(1);
    expect(mine()[0]).toMatchObject({ kind: "measure", ref: `mfa_registered:${monthKey(NOW)}`, createdBy: "SecAnalyst" });
    expect(mine()[0].summary).toContain("91%");
    expect(mine()[0].summary).toContain("Not met");

    expect(recordMeasureEvidence(NOW).added).toBe(0);
    const nextMonth = new Date(2026, 11, 1, 9, 0, 0);
    expect(recordMeasureEvidence(nextMonth).added).toBeGreaterThan(5);
    expect(mine().map((e) => e.ref)).toEqual(["mfa_registered:2026-11", "mfa_registered:2026-12"]);

    const detail = await getControl("cyber-essentials", mfa.id);
    expect(detail?.evidenceTotal).toBe(2);
    expect(detail?.evidence[0].ref).toBe("mfa_registered:2026-12"); // newest first
    expect((await getFramework("cyber-essentials"))?.evidenceCounts[mfa.id]).toBe(2);
  });
});

describe("related controls across frameworks", () => {
  it("lists controls with the same topic in other frameworks only", async () => {
    const db = freshDb();
    const mfa = control(db, "cyber-essentials", "CE-AC-4");
    const detail = await getControl("cyber-essentials", mfa.id);
    expect(detail?.theme?.key).toBe("mfa");
    expect(detail?.related.map((r) => `${r.frameworkSlug} ${r.ref}`)).toEqual([
      "cis-v8-ig1 6.3",
      "cis-v8-ig1 6.4",
      "cis-v8-ig1 6.5",
      "iso-27001 A.8.5",
    ]);

    const none = control(db, "nist-csf-2", "ID.IM");
    expect((await getControl("nist-csf-2", none.id))?.related).toEqual([]);
  });

  it("copies status, owner and evidence to related controls and to nothing else", () => {
    const db = freshDb();
    const source = control(db, "cyber-essentials", "CE-AC-4");
    db.update(controls)
      .set({ status: "implemented", owner: "IT Manager", evidence: "Conditional Access policy CA001", notes: "source only" })
      .where(eq(controls.id, source.id))
      .run();
    const related = control(db, "cis-v8-ig1", "6.3");
    const untouched = control(db, "cis-v8-ig1", "6.4"); // related, but not ticked
    const sameFramework = control(db, "cyber-essentials", "CE-AC-5");
    const otherTopic = control(db, "iso-27001", "A.8.13");

    const updated = copyControlToRelated(source.id, [related.id, related.id, sameFramework.id, otherTopic.id, 999_999], "Test Admin");
    expect(updated).toEqual(["cis-v8-ig1 6.3"]);
    expect(control(db, "cis-v8-ig1", "6.3")).toMatchObject({
      status: "implemented",
      owner: "IT Manager",
      evidence: "Conditional Access policy CA001",
      notes: null, // notes are not copied
      updatedBy: "Test Admin",
    });
    for (const c of [untouched, sameFramework, otherTopic]) {
      expect(control(db, c.frameworkSlug, c.ref)).toMatchObject({ status: "not_started", owner: null, evidence: null });
    }
    expect(copyControlToRelated(999_999, [related.id], "Test Admin")).toEqual([]);
  });

  it("builds the by-topic view", async () => {
    freshDb();
    const { frameworks, topics } = await getTopicMatrix();
    expect(frameworks.map((f) => f.slug)).toEqual(["cyber-essentials", "cis-v8-ig1", "iso-27001", "nist-csf-2"]);
    const mfa = topics.find((t) => t.key === "mfa");
    expect(mfa?.label).toBe("Multi-factor authentication");
    expect(mfa?.cells["cis-v8-ig1"]).toMatchObject({ total: 3, weakest: "not_started" });
    expect(mfa?.cells["nist-csf-2"]).toMatchObject({ total: 0, weakest: null });
    const none = topics.find((t) => t.key === null);
    expect(none?.cells["nist-csf-2"].total).toBe(1);
    // Every control appears exactly once.
    expect(topics.reduce((sum, t) => sum + t.total, 0)).toBe(200);
  });
});
