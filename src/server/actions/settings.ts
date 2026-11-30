"use server";

import { asc, eq, sql } from "drizzle-orm";
import { z } from "zod";
import { CONNECTOR_IDS, CONNECTOR_META } from "@/lib/connectors-meta";
import { audit } from "@/server/audit";
import { getConnector } from "@/server/connectors/registry";
import { getDb } from "@/server/db/client";
import { incidents, ownerRules, risks } from "@/server/db/schema";
import type { CoverSettings } from "@/server/cover";
import type { AutoPolicy } from "@/server/domain/remediation";
import { freezeReport, parseMonth } from "@/server/reports/monthly";
import { setSetting } from "@/server/settings";
import type { NotifyPrefs } from "@/server/sync/notify";
import { redact, runConnector } from "@/server/sync/runner";
import { adminAction, f, UserError } from "./safe";

const connectorId = z.enum(CONNECTOR_IDS);

export const syncNow = adminAction("connector.sync", z.object({ id: connectorId }), async ({ id }, user) => {
  const result = await runConnector(id, user.email);
  audit(user.email, "connector.sync_requested", id, { ok: result.ok });
  if (!result.ok) throw new UserError(result.message);
  return { message: result.message };
});

export const testConnector = adminAction("connector.test", z.object({ id: connectorId }), async ({ id }, user) => {
  const connector = getConnector(id);
  const meta = CONNECTOR_META[id];
  if (!connector) throw new UserError("Unknown connector.");
  if (!connector.isConfigured()) {
    throw new UserError(`${meta.name} is not configured. Set ${meta.envVars.join(", ")} on the server and restart.`);
  }
  try {
    const message = await connector.test();
    audit(user.email, "connector.tested", id, { ok: true });
    return { message };
  } catch (error) {
    audit(user.email, "connector.tested", id, { ok: false });
    throw new UserError(redact(error instanceof Error ? error.message : "The test failed."));
  }
});

const days = z.coerce.number().int().min(1).max(365);

export const saveSlaPolicy = adminAction(
  "settings.sla",
  z.object({ critical: days, high: days, medium: days, low: days, kev: days }),
  async (policy, user) => {
    if (!(policy.critical <= policy.high && policy.high <= policy.medium && policy.medium <= policy.low)) {
      throw new UserError("More severe findings must not have a longer window than less severe ones.");
    }
    setSetting("sla.policy", policy);
    audit(user.email, "settings.sla_changed", null, policy);
    return { message: "SLA policy saved. Due dates are recalculated immediately." };
  },
);

export const saveNotifyPrefs = adminAction(
  "settings.notify",
  z.object({
    alerts: z.string().optional(),
    digest: z.string().optional(),
    breaches: z.string().optional(),
    connectors: z.string().optional(),
    minSeverity: z.coerce.number().int().min(2).max(4),
  }),
  async (input, user) => {
    const prefs: NotifyPrefs = {
      alerts: input.alerts === "on",
      digest: input.digest === "on",
      breaches: input.breaches === "on",
      connectors: input.connectors === "on",
      minSeverity: input.minSeverity,
    };
    setSetting("notify", prefs);
    audit(user.email, "settings.notify_changed", null, prefs);
    return { message: "Notification settings saved." };
  },
);

export const removeSamples = adminAction("settings.remove_samples", z.object({}), async (_input, user) => {
  const db = getDb();
  const removedRisks = db.delete(risks).where(eq(risks.isSample, true)).run().changes;
  const removedIncidents = db.delete(incidents).where(eq(incidents.isSample, true)).run().changes;
  audit(user.email, "settings.samples_removed", null, { risks: removedRisks, incidents: removedIncidents });
  return { message: `Removed ${removedRisks} sample risks and ${removedIncidents} sample incidents.` };
});

export const saveReportNotes = adminAction(
  "report.notes",
  z.object({ month: z.string().regex(/^\d{4}-\d{2}$/), notes: f.optionalText(8000) }),
  async ({ month, notes }, user) => {
    setSetting(`report.notes.${month}`, notes ?? "");
    audit(user.email, "report.notes_saved", month);
    return { message: "Commentary saved." };
  },
);

// ── Remediation automation ─────────────────────────────────────────────

export const saveAutoPolicy = adminAction(
  "settings.automation",
  z.object({
    enabled: z.string().optional(),
    kev: z.string().optional(),
    jira: z.string().optional(),
    minSeverity: z.coerce.number().int().refine((n) => [0, 3, 4].includes(n), "Choose one of the options"),
    maxPerRun: z.coerce.number().int().min(1).max(50),
    remindDays: z.coerce.number().int().min(1).max(14),
    defaultOwner: f.text(120),
  }),
  async (input, user) => {
    const policy: AutoPolicy = {
      enabled: input.enabled === "on",
      kev: input.kev === "on",
      jira: input.jira === "on",
      minSeverity: input.minSeverity,
      maxPerRun: input.maxPerRun,
      remindDays: input.remindDays,
      defaultOwner: input.defaultOwner,
    };
    if (policy.enabled && !policy.kev && policy.minSeverity === 0) {
      throw new UserError("Choose at least one thing to raise automatically, or switch automatic raising off.");
    }
    setSetting("remediation.auto", policy);
    audit(user.email, "settings.automation_changed", null, policy);
    return {
      message: policy.enabled
        ? "Saved. Items are raised at the next scanner sync, or straight away with Run now."
        : "Saved. Automatic raising is off; reminders and scan confirmation still apply.",
    };
  },
);

const ASSET_TYPES = ["workstation", "server", "network", "cloud", "printer", "mobile", "other"];

export const addOwnerRule = adminAction(
  "settings.owner_rule_add",
  z.object({
    field: z.enum(["product", "hostname", "asset_type"]),
    pattern: f.text(120),
    owner: f.text(120),
    jiraAccountId: f.optionalText(128),
  }),
  async (input, user) => {
    const pattern = input.field === "asset_type" ? input.pattern.toLowerCase() : input.pattern;
    if (input.field === "asset_type" && !ASSET_TYPES.includes(pattern)) {
      throw new UserError(`Device type must be one of: ${ASSET_TYPES.join(", ")}.`);
    }
    if (input.jiraAccountId && !/^[A-Za-z0-9:_-]+$/.test(input.jiraAccountId)) {
      throw new UserError("That does not look like a Jira account ID. Leave it blank to assign in Jira by hand.");
    }
    const db = getDb();
    const sort = (db.get<{ n: number }>(sql`SELECT coalesce(max(sort), 0) AS n FROM owner_rule`)?.n ?? 0) + 1;
    db.insert(ownerRules)
      .values({ sort, field: input.field, pattern, owner: input.owner, jiraAccountId: input.jiraAccountId, createdAt: new Date(), createdBy: user.name })
      .run();
    audit(user.email, "settings.owner_rule_added", `${input.field}: ${pattern}`, { owner: input.owner });
    return { message: "Rule added at the end of the list." };
  },
);

export const deleteOwnerRule = adminAction("settings.owner_rule_delete", z.object({ id: f.id }), async ({ id }, user) => {
  const db = getDb();
  const rule = db.select().from(ownerRules).where(eq(ownerRules.id, id)).get();
  if (!rule) throw new UserError("That rule no longer exists.");
  db.delete(ownerRules).where(eq(ownerRules.id, id)).run();
  audit(user.email, "settings.owner_rule_deleted", `${rule.field}: ${rule.pattern}`, { owner: rule.owner });
  return { message: "Rule removed." };
});

/** Rules apply top to bottom, so order matters. */
export const moveOwnerRule = adminAction(
  "settings.owner_rule_move",
  z.object({ id: f.id, direction: z.enum(["up", "down"]) }),
  async ({ id, direction }, user) => {
    const db = getDb();
    const rules = db.select().from(ownerRules).orderBy(asc(ownerRules.sort), asc(ownerRules.id)).all();
    const index = rules.findIndex((r) => r.id === id);
    const swap = direction === "up" ? index - 1 : index + 1;
    if (index < 0 || swap < 0 || swap >= rules.length) return { message: "Already at the end." };
    [rules[index], rules[swap]] = [rules[swap], rules[index]];
    db.transaction((tx) => {
      rules.forEach((rule, i) => tx.update(ownerRules).set({ sort: i + 1 }).where(eq(ownerRules.id, rule.id)).run());
    });
    audit(user.email, "settings.owner_rule_moved", String(id), { direction });
    return { message: "Order saved." };
  },
);

// ── Cover mode ─────────────────────────────────────────────────────────

const day = z
  .string()
  .optional()
  .transform((v) => (v && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : null));

export const saveCover = adminAction(
  "settings.cover",
  z.object({
    enabled: z.string().optional(),
    deputy: f.optionalText(120),
    from: day,
    until: day,
    guidance: f.optionalText(4000),
  }),
  async (input, user) => {
    const cover: CoverSettings = {
      enabled: input.enabled === "on",
      deputy: input.deputy ?? "",
      from: input.from,
      until: input.until,
      guidance: input.guidance ?? "",
    };
    if (cover.enabled && !cover.deputy) throw new UserError("Say who is covering.");
    if (cover.from && cover.until && cover.until < cover.from) {
      throw new UserError("The last day of cover is before the first.");
    }
    setSetting("cover", cover);
    audit(user.email, "settings.cover_changed", cover.deputy || null, { enabled: cover.enabled, from: cover.from, until: cover.until });
    return { message: cover.enabled ? "Cover saved. It switches itself off after the last day." : "Cover is off." };
  },
);

/** Store (or replace) the frozen copy of a closed month's report. */
export const refreezeReport = adminAction(
  "report.freeze",
  z.object({ month: z.string().regex(/^\d{4}-\d{2}$/) }),
  async ({ month }, user) => {
    const now = new Date();
    if (parseMonth(month, now).isCurrent || parseMonth(month, now).start.getTime() > now.getTime()) {
      throw new UserError("Only a month that has closed can be frozen.");
    }
    freezeReport(month, now);
    audit(user.email, "report.frozen", month);
    return { message: "Report frozen as it stands now." };
  },
);
