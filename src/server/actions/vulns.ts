"use server";

import { and, eq, ne, sql } from "drizzle-orm";
import { z } from "zod";
import { DAY_MS, formatDate } from "@/lib/format";
import { SEVERITY_LABEL, toSeverity } from "@/lib/severity";
import { audit } from "@/server/audit";
import { createIssue } from "@/server/connectors/jira";
import { getDb } from "@/server/db/client";
import { exceptions, remediations, risks, vulnerabilities } from "@/server/db/schema";
import { slaDueAt } from "@/server/domain/sla";
import { getEnv } from "@/server/env";
import { getSlaPolicy } from "@/server/metrics";
import { adminAction, f, UserError } from "./safe";

type Vuln = typeof vulnerabilities.$inferSelect;

function openFindings(vulnerabilityId: number) {
  return getDb().all<{ hostname: string; ip: string | null; firstSeen: number }>(
    sql`SELECT a.hostname AS hostname, a.ip AS ip, f.firstSeen AS firstSeen FROM finding f JOIN asset a ON a.id = f.assetId
        WHERE f.vulnerabilityId = ${vulnerabilityId} AND f.state != 'fixed' ORDER BY a.hostname`,
  );
}

/** Text of the Jira issue: what it is, what to do, and which machines. */
function issueDescription(vuln: Vuln, hosts: ReturnType<typeof openFindings>, dueAt: Date | null, id: number) {
  const lines = [
    `Vulnerability: ${vuln.name}`,
    `Severity: ${SEVERITY_LABEL[toSeverity(vuln.severity)]}${vuln.cvss != null ? ` (CVSS ${vuln.cvss})` : ""}${vuln.vpr != null ? `, VPR ${vuln.vpr}` : ""}`,
  ];
  if (vuln.cves.length) lines.push(`CVEs: ${vuln.cves.join(", ")}`);
  if (vuln.kev) lines.push("Known to be exploited in the wild (CISA KEV).");
  if (dueAt) lines.push(`Remediation due: ${formatDate(dueAt)}`);
  if (vuln.solution) lines.push("", "What to do:", vuln.solution);
  lines.push("", `Affected assets (${hosts.length}):`);
  for (const h of hosts.slice(0, 50)) lines.push(`- ${h.hostname}${h.ip ? ` (${h.ip})` : ""}`);
  if (hosts.length > 50) lines.push(`… and ${hosts.length - 50} more. See the link below for the full list.`);
  lines.push("", `Raised from SecAnalyst: ${getEnv().APP_BASE_URL.replace(/\/$/, "")}/vulnerabilities/${id}`);
  return lines.join("\n");
}

async function raiseJira(vuln: Vuln, dueAt: Date | null) {
  const hosts = openFindings(vuln.id);
  return createIssue({
    summary: `[Security] ${vuln.name}`,
    description: issueDescription(vuln, hosts, dueAt, vuln.id),
    labels: ["security", "vulnerability", ...(vuln.kev ? ["kev"] : [])],
    dueDate: dueAt,
  });
}

export const createRemediation = adminAction(
  "remediation.create",
  z.object({
    vulnerabilityId: f.id,
    owner: f.text(120),
    dueAt: f.optionalDate,
    notes: f.optionalText(2000),
    jira: z.string().optional(),
  }),
  async (input, user) => {
    const db = getDb();
    const vuln = db.select().from(vulnerabilities).where(eq(vulnerabilities.id, input.vulnerabilityId)).get();
    if (!vuln) throw new UserError("That vulnerability no longer exists.");
    // One remediation item per vulnerability at a time, never one per host.
    const active = db
      .select({ ref: remediations.ref })
      .from(remediations)
      .where(and(eq(remediations.vulnerabilityId, vuln.id), sql`${remediations.status} IN ('open', 'in_progress')`))
      .get();
    if (active) throw new UserError(`${active.ref} is already open for this vulnerability.`);

    const hosts = openFindings(vuln.id);
    if (hosts.length === 0) throw new UserError("There are no open findings left to remediate.");
    const earliest = Math.min(...hosts.map((h) => h.firstSeen));
    const dueAt = input.dueAt ?? slaDueAt(new Date(earliest), vuln.severity, vuln.kev, getSlaPolicy());

    const next = (db.get<{ n: number }>(sql`SELECT coalesce(max(id), 0) AS n FROM remediation`)?.n ?? 0) + 1;
    const ref = `REM-${String(next).padStart(4, "0")}`;
    const row = db
      .insert(remediations)
      .values({
        ref,
        vulnerabilityId: vuln.id,
        title: vuln.name,
        owner: input.owner,
        dueAt,
        notes: input.notes,
        createdAt: new Date(),
        createdBy: user.name,
      })
      .returning({ id: remediations.id })
      .get();
    audit(user.email, "remediation.created", ref, { vulnerability: vuln.name, hosts: hosts.length });

    if (input.jira !== "on") return { message: `${ref} created.` };
    try {
      const issue = await raiseJira(vuln, dueAt);
      db.update(remediations)
        .set({ jiraKey: issue.key, jiraUrl: issue.url, jiraStatus: "To Do", jiraStatusCategory: "new", jiraSyncedAt: new Date() })
        .where(eq(remediations.id, row.id))
        .run();
      audit(user.email, "jira.issue_created", issue.key, { remediation: ref, demo: issue.demo });
      return {
        message: issue.demo
          ? `${ref} created with placeholder issue ${issue.key} (Jira is not connected).`
          : `${ref} created and Jira issue ${issue.key} raised.`,
      };
    } catch (error) {
      // The remediation item stands; the Jira issue can be raised again from its row.
      const reason = error instanceof Error ? error.message : "unknown error";
      return { message: `${ref} created, but the Jira issue failed: ${reason}` };
    }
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
    const vuln = db.select().from(vulnerabilities).where(eq(vulnerabilities.id, item.vulnerabilityId)).get();
    if (!vuln) throw new UserError("That vulnerability no longer exists.");
    let issue;
    try {
      issue = await raiseJira(vuln, item.dueAt);
    } catch (error) {
      throw new UserError(error instanceof Error ? error.message : "Jira did not accept the issue.");
    }
    db.update(remediations)
      .set({ jiraKey: issue.key, jiraUrl: issue.url, jiraStatus: "To Do", jiraStatusCategory: "new", jiraSyncedAt: new Date() })
      .where(eq(remediations.id, id))
      .run();
    audit(user.email, "jira.issue_created", issue.key, { remediation: item.ref, demo: issue.demo });
    return { message: issue.demo ? `Placeholder issue ${issue.key} attached.` : `Jira issue ${issue.key} raised.` };
  },
);

export const updateRemediation = adminAction(
  "remediation.update",
  z.object({
    id: f.id,
    status: z.enum(["open", "in_progress", "done", "cancelled"]),
    owner: f.text(120),
    dueAt: f.optionalDate,
    notes: f.optionalText(2000),
  }),
  async ({ id, ...values }, user) => {
    const db = getDb();
    const item = db.select().from(remediations).where(eq(remediations.id, id)).get();
    if (!item) throw new UserError("That remediation item no longer exists.");
    if (values.status === "open" || values.status === "in_progress") {
      const other = db
        .select({ ref: remediations.ref })
        .from(remediations)
        .where(
          and(
            eq(remediations.vulnerabilityId, item.vulnerabilityId),
            ne(remediations.id, id),
            sql`${remediations.status} IN ('open', 'in_progress')`,
          ),
        )
        .get();
      if (other) throw new UserError(`${other.ref} is already open for this vulnerability.`);
    }
    db.update(remediations).set(values).where(eq(remediations.id, id)).run();
    audit(user.email, "remediation.updated", item.ref, { from: item.status, to: values.status });
    return { message: `${item.ref} saved.` };
  },
);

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
