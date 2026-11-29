"use server";

import { eq } from "drizzle-orm";
import { z } from "zod";
import { CONNECTOR_IDS, CONNECTOR_META } from "@/lib/connectors-meta";
import { audit } from "@/server/audit";
import { getConnector } from "@/server/connectors/registry";
import { getDb } from "@/server/db/client";
import { incidents, risks } from "@/server/db/schema";
import { setSetting } from "@/server/settings";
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
    minSeverity: z.coerce.number().int().min(2).max(4),
  }),
  async (input, user) => {
    const prefs = { alerts: input.alerts === "on", digest: input.digest === "on", minSeverity: input.minSeverity };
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
