"use server";

import { eq, sql } from "drizzle-orm";
import { z } from "zod";
import { DAY_MS, formatDate } from "@/lib/format";
import { audit } from "@/server/audit";
import { getDb } from "@/server/db/client";
import { exceptions, remediations, risks, vulnerabilities } from "@/server/db/schema";
import { fixKeyOf } from "@/server/domain/product";
import {
  ACTIVE_SQL,
  createItem,
  earliestDue,
  raiseIssue,
  resolveOwner,
  runRemediationAutomation,
  unassignedVulns,
} from "@/server/domain/remediation";
import { adminAction, f, UserError } from "./safe";

const linkedVulnIds = (remediationId: number) =>
  getDb()
    .all<{ id: number }>(sql`SELECT vulnerabilityId AS id FROM remediation_vuln WHERE remediationId = ${remediationId}`)
    .map((r) => r.id);

const openFindingCount = (ids: number[]) =>
  getDb().get<{ n: number }>(
    sql`SELECT count(*) AS n FROM finding WHERE state != 'fixed' AND vulnerabilityId IN (${sql.join(ids.length ? ids.map((id) => sql`${id}`) : [sql`-1`], sql`, `)})`,
  )?.n ?? 0;

/**
 * Raise a remediation item: for one vulnerability, or for every open
 * vulnerability the same product update clears. A vulnerability belongs to
 * at most one live item, so the fixer never gets two tickets for one fix.
 */
export const createRemediation = adminAction(
  "remediation.create",
  z.object({
    vulnerabilityId: z.string().optional(),
    fixKey: f.optionalText(200),
    scope: z.enum(["one", "product"]).optional(),
    owner: f.optionalText(120),
    dueAt: f.optionalDate,
    notes: f.optionalText(2000),
    jira: z.string().optional(),
  }),
  async (input, user) => {
    const db = getDb();
    let ids: number[];
    let title: string;
    let fixKey: string | null = null;

    if (input.fixKey) {
      const members = unassignedVulns(input.fixKey);
      if (members.length === 0) {
        throw new UserError("Every open vulnerability for this product already has a remediation item.");
      }
      ids = members.map((m) => m.id);
      fixKey = input.fixKey;
      title = `Update ${members[0].product}`;
    } else {
      const id = Number(input.vulnerabilityId);
      const vuln = Number.isInteger(id) ? db.select().from(vulnerabilities).where(eq(vulnerabilities.id, id)).get() : undefined;
      if (!vuln) throw new UserError("That vulnerability no longer exists.");
      const active = db.get<{ ref: string }>(
        sql`SELECT r.ref AS ref FROM remediation r JOIN remediation_vuln rv ON rv.remediationId = r.id
            WHERE rv.vulnerabilityId = ${vuln.id} AND r.status IN ${ACTIVE_SQL} LIMIT 1`,
      );
      if (active) throw new UserError(`${active.ref} is already open for this vulnerability.`);
      if (input.scope === "product" && vuln.product) {
        fixKey = fixKeyOf(vuln.product);
        ids = unassignedVulns(fixKey).map((m) => m.id);
        if (!ids.includes(vuln.id)) ids.push(vuln.id);
        title = `Update ${vuln.product}`;
      } else {
        ids = [vuln.id];
        title = vuln.name;
      }
    }
    if (openFindingCount(ids) === 0) throw new UserError("There are no open findings left to remediate.");

    // A typed owner wins; otherwise the owner rules in Settings decide.
    const suggested = resolveOwner(ids);
    const owner = input.owner ?? suggested.owner;
    const item = createItem({
      vulnerabilityIds: ids,
      title,
      owner,
      fixKey,
      dueAt: input.dueAt ?? earliestDue(ids, new Date()),
      notes: input.notes,
      createdBy: user.name,
    });
    audit(user.email, "remediation.created", item.ref, { title, vulnerabilities: ids.length, owner });

    const redirectTo = `/vulnerabilities/remediation/${item.id}`;
    if (input.jira !== "on") return { redirectTo };
    try {
      await raiseIssue(item, user.email, owner === suggested.owner ? suggested.jiraAccountId : null);
    } catch (error) {
      // The remediation item stands; the Jira issue can be raised again from its page.
      console.error(`jira issue for ${item.ref} failed:`, error instanceof Error ? error.message : error);
    }
    return { redirectTo };
  },
);

export const raiseJiraForRemediation = adminAction(
  "remediation.jira",
  z.object({ id: f.id }),
  async ({ id }, user) => {
    const db = getDb();
    const item = db.select().from(remediations).where(eq(remediations.id, id)).get();
    if (!item) throw new UserError("That remediation item no longer exists.");
    if (item.jiraKey) throw new UserError(`${item.ref} already has issue ${item.jiraKey}.`);
    const suggested = resolveOwner(linkedVulnIds(id));
    let issue;
    try {
      issue = await raiseIssue(item, user.email, item.owner === suggested.owner ? suggested.jiraAccountId : null);
    } catch (error) {
      throw new UserError(error instanceof Error ? error.message : "Jira did not accept the issue.");
    }
    return { message: issue.demo ? `Placeholder issue ${issue.key} attached (Jira is not connected).` : `Jira issue ${issue.key} raised.` };
  },
);

/**
 * Edit a live item. "Done" is not offered: an item closes when the scanner
 * stops reporting the problem. "Fix applied" (awaiting_scan) says the work
 * is finished and the next scan should confirm it.
 */
export const updateRemediation = adminAction(
  "remediation.update",
  z.object({
    id: f.id,
    status: z.enum(["open", "in_progress", "awaiting_scan", "cancelled"]),
    owner: f.text(120),
    dueAt: f.optionalDate,
    notes: f.optionalText(2000),
  }),
  async ({ id, ...values }, user) => {
    const db = getDb();
    const item = db.select().from(remediations).where(eq(remediations.id, id)).get();
    if (!item) throw new UserError("That remediation item no longer exists.");
    if (item.status === "done") {
      throw new UserError("This item is closed: the scanner confirmed the fix. Raise a new item if the problem has returned.");
    }
    if (item.status === "cancelled" && values.status !== "cancelled") {
      const clash = db.get<{ ref: string }>(
        sql`SELECT r.ref AS ref FROM remediation r JOIN remediation_vuln rv ON rv.remediationId = r.id
            WHERE r.id != ${id} AND r.status IN ${ACTIVE_SQL}
              AND rv.vulnerabilityId IN (SELECT vulnerabilityId FROM remediation_vuln WHERE remediationId = ${id}) LIMIT 1`,
      );
      if (clash) throw new UserError(`${clash.ref} now covers the same vulnerability, so this item cannot be reopened.`);
    }
    db.update(remediations).set(values).where(eq(remediations.id, id)).run();
    audit(user.email, "remediation.updated", item.ref, { from: item.status, to: values.status });
    // If the scanner already agrees, close it now and not at the next sync.
    await runRemediationAutomation(new Date(), user.email);
    return { message: `${item.ref} saved.` };
  },
);

/** Apply the automation rules now, without waiting for the next sync. */
export const runAutomationNow = adminAction("remediation.automation_run", z.object({}), async (_input, user) => {
  const r = await runRemediationAutomation(new Date(), user.email);
  audit(user.email, "remediation.automation_run", null, r);
  const parts = [
    r.raised && `${r.raised} raised`,
    r.attached && `${r.attached} vulnerabilities added to existing items`,
    r.verified && `${r.verified} confirmed fixed`,
    r.reminded && `${r.reminded} reminders sent`,
    r.waiting && `${r.waiting} more waiting for the next run`,
  ].filter(Boolean);
  return { message: parts.length ? `Done: ${parts.join(", ")}.` : "Done. Nothing needed changing." };
});

export const createException = adminAction(
  "exception.create",
  z.object({
    vulnerabilityId: f.id,
    assetId: z.string().optional(),
    justification: f.text(2000),
    approver: f.text(120),
    expiresAt: f.date,
    addRisk: z.string().optional(),
  }),
  async (input, user) => {
    const db = getDb();
    const now = new Date();
    const vuln = db.select().from(vulnerabilities).where(eq(vulnerabilities.id, input.vulnerabilityId)).get();
    if (!vuln) throw new UserError("That vulnerability no longer exists.");
    // End of the chosen day, so "expires on the 12th" includes the 12th.
    const expiresAt = new Date(input.expiresAt.getTime() + DAY_MS - 1);
    if (expiresAt.getTime() <= now.getTime()) throw new UserError("The expiry date must be in the future.");
    if (expiresAt.getTime() > now.getTime() + 366 * DAY_MS) {
      throw new UserError("Exceptions can run for at most one year. Renew it when it expires.");
    }
    const assetId = input.assetId && input.assetId !== "all" ? Number(input.assetId) : null;

    let riskId: number | null = null;
    if (input.addRisk === "on") {
      const next =
        (db.get<{ n: number }>(sql`SELECT coalesce(max(cast(substr(ref, 3) AS INTEGER)), 0) AS n FROM risk`)?.n ?? 0) + 1;
      const impact = Math.max(2, Math.min(5, vuln.severity + 1));
      riskId = db
        .insert(risks)
        .values({
          ref: `R-${String(next).padStart(3, "0")}`,
          title: `Accepted vulnerability: ${vuln.name}`.slice(0, 160),
          description: `Exception approved by ${input.approver}. ${input.justification}`,
          category: "Cyber attack",
          owner: input.approver,
          likelihood: vuln.kev ? 4 : 3,
          impact,
          residualLikelihood: vuln.kev ? 4 : 3,
          residualImpact: impact,
          treatment: "accept",
          treatmentPlan: "Accepted until the exception expires, then remediate or re-approve.",
          status: "accepted",
          reviewAt: expiresAt,
          createdAt: now,
          updatedAt: now,
        })
        .returning({ id: risks.id })
        .get().id;
    }

    db.insert(exceptions)
      .values({
        vulnerabilityId: vuln.id,
        assetId,
        justification: input.justification,
        approver: input.approver,
        expiresAt,
        riskId,
        createdAt: now,
        createdBy: user.name,
      })
      .run();
    audit(user.email, "exception.created", vuln.name, { approver: input.approver, expires: formatDate(expiresAt), assetId });
    return { message: `Exception recorded until ${formatDate(expiresAt)}.` };
  },
);

export const revokeException = adminAction("exception.revoke", z.object({ id: f.id }), async ({ id }, user) => {
  const db = getDb();
  const existing = db.select().from(exceptions).where(eq(exceptions.id, id)).get();
  if (!existing) throw new UserError("That exception no longer exists.");
  db.update(exceptions).set({ revokedAt: new Date() }).where(eq(exceptions.id, id)).run();
  audit(user.email, "exception.revoked", String(id));
  return { message: "Exception revoked. The SLA clock applies again." };
});
