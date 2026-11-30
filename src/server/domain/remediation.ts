import "server-only";
import { asc, eq, sql } from "drizzle-orm";
import { DAY_MS, formatDate } from "@/lib/format";
import { SEVERITY_LABEL, toSeverity } from "@/lib/severity";
import { audit } from "@/server/audit";
import { addComment, createIssue, isPlaceholderIssue } from "@/server/connectors/jira";
import { getDb } from "@/server/db/client";
import { ownerRules, remediationVulns, remediations, type OwnerRuleRow, type RemediationRow } from "@/server/db/schema";
import { getEnv } from "@/server/env";
import { exceptedSql, getSlaPolicy, slaDueSql } from "@/server/metrics";
import { getSetting } from "@/server/settings";
import { fixKeyOf, globMatch } from "./product";

// Remediation items: the unit of work handed to whoever applies a fix.
// An item covers one vulnerability, or every vulnerability cleared by the
// same update ("Update Mozilla Firefox"). The rules here keep the chase
// moving without the analyst: raising, assigning, reminding, and closing an
// item only when the scanner agrees the fix has landed.

/** Statuses in which an item is still live work. */
export const ACTIVE_STATUSES = ["open", "in_progress", "awaiting_scan"] as const;
export const ACTIVE_SQL = sql`('open', 'in_progress', 'awaiting_scan')`;

export type AutoPolicy = {
  /** Raise items without being asked. Off until an Admin switches it on. */
  enabled: boolean;
  /** Raise for anything on the CISA exploited list. */
  kev: boolean;
  /** Raise at or above this severity (3 high, 4 critical). 0 = exploited list only. */
  minSeverity: number;
  /** Raise a Jira issue with each automatic item. */
  jira: boolean;
  /** Ceiling per run, so a first sync cannot flood Jira. */
  maxPerRun: number;
  /** Days before the deadline at which the Jira issue gets a reminder. */
  remindDays: number;
  /** Owner when no rule matches. */
  defaultOwner: string;
};

export const DEFAULT_AUTO: AutoPolicy = {
  enabled: false,
  kev: true,
  minSeverity: 4,
  jira: true,
  maxPerRun: 10,
  remindDays: 3,
  defaultOwner: "Unassigned",
};

export function getAutoPolicy(): AutoPolicy {
  return { ...DEFAULT_AUTO, ...getSetting<Partial<AutoPolicy>>("remediation.auto", {}) };
}

const idList = (ids: number[]) => sql.join(ids.length ? ids.map((id) => sql`${id}`) : [sql`-1`], sql`, `);

// ── Owner rules ────────────────────────────────────────────────────────

export type OwnerMatch = { owner: string; jiraAccountId: string | null; rule: OwnerRuleRow | null };

/** Pure: which rule, if any, claims work on these products and devices. */
export function matchOwnerRule(
  rules: OwnerRuleRow[],
  products: string[],
  devices: { hostname: string; type: string }[],
): OwnerRuleRow | null {
  for (const rule of rules) {
    if (rule.field === "product") {
      if (products.some((p) => globMatch(rule.pattern, p))) return rule;
      continue;
    }
    if (devices.length === 0) continue;
    const hits = devices.filter((d) =>
      rule.field === "hostname" ? globMatch(rule.pattern, d.hostname) : d.type === rule.pattern.trim().toLowerCase(),
    ).length;
    // A device rule claims the work when it covers at least half the affected devices.
    if (hits * 2 >= devices.length) return rule;
  }
  return null;
}

/** Who should own a fix for these vulnerabilities, from the rules in Settings. */
export function resolveOwner(vulnerabilityIds: number[]): OwnerMatch {
  const db = getDb();
  const rules = db.select().from(ownerRules).orderBy(asc(ownerRules.sort), asc(ownerRules.id)).all();
  const products = db
    .all<{ product: string | null }>(sql`SELECT DISTINCT product FROM vulnerability WHERE id IN (${idList(vulnerabilityIds)})`)
    .map((r) => r.product)
    .filter((p): p is string => Boolean(p));
  const devices = db.all<{ hostname: string; type: string }>(
    sql`SELECT DISTINCT a.hostname AS hostname, a.type AS type FROM finding f JOIN asset a ON a.id = f.assetId
        WHERE f.vulnerabilityId IN (${idList(vulnerabilityIds)}) AND f.state != 'fixed'`,
  );
  const rule = matchOwnerRule(rules, products, devices);
  return rule
    ? { owner: rule.owner, jiraAccountId: rule.jiraAccountId, rule }
    : { owner: getAutoPolicy().defaultOwner, jiraAccountId: null, rule: null };
}

// ── Reading state ──────────────────────────────────────────────────────

export type Remaining = { links: number; findings: number; devices: number };

/** For every item: how many vulnerabilities it covers and what is still open (exceptions excluded). */
export function remainingByItem(now: Date): Map<number, Remaining> {
  const t = now.getTime();
  const rows = getDb().all<{ id: number; links: number; findings: number; devices: number }>(
    sql`SELECT rv.remediationId AS id, count(DISTINCT rv.vulnerabilityId) AS links,
          count(f.id) AS findings, count(DISTINCT f.assetId) AS devices
        FROM remediation_vuln rv
        LEFT JOIN finding f ON f.vulnerabilityId = rv.vulnerabilityId AND f.state != 'fixed' AND NOT ${exceptedSql(t)}
        GROUP BY rv.remediationId`,
  );
  return new Map(rows.map((r) => [r.id, { links: r.links, findings: r.findings, devices: r.devices }]));
}

/** Earliest remediation deadline among the open findings of these vulnerabilities. */
export function earliestDue(vulnerabilityIds: number[], now: Date): Date | null {
  const t = now.getTime();
  const row = getDb().get<{ due: number | null }>(
    sql`SELECT min(${slaDueSql(getSlaPolicy())}) AS due FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId
        WHERE f.vulnerabilityId IN (${idList(vulnerabilityIds)}) AND f.state != 'fixed' AND NOT ${exceptedSql(t)}`,
  );
  return row?.due != null ? new Date(row.due) : null;
}

/** Vulnerabilities with open findings and no live item, optionally limited to one product. */
export function unassignedVulns(fixKey?: string) {
  return getDb().all<{ id: number; name: string; product: string | null; severity: number; kev: number }>(
    sql`SELECT v.id AS id, v.name AS name, v.product AS product, v.severity AS severity, v.kev AS kev FROM vulnerability v
        WHERE EXISTS (SELECT 1 FROM finding f WHERE f.vulnerabilityId = v.id AND f.state != 'fixed')
          AND NOT EXISTS (SELECT 1 FROM remediation_vuln rv JOIN remediation r ON r.id = rv.remediationId
                          WHERE rv.vulnerabilityId = v.id AND r.status IN ${ACTIVE_SQL})
          ${fixKey ? sql`AND lower(v.product) = ${fixKey}` : sql``}
        ORDER BY v.kev DESC, v.severity DESC, v.name`,
  );
}

// ── Creating ───────────────────────────────────────────────────────────

export type NewItem = {
  vulnerabilityIds: number[];
  title: string;
  owner: string;
  fixKey?: string | null;
  dueAt?: Date | null;
  notes?: string | null;
  auto?: boolean;
  createdBy: string;
};

export function createItem(input: NewItem, now = new Date()): RemediationRow {
  const db = getDb();
  return db.transaction((tx) => {
    const inserted = tx
      .insert(remediations)
      .values({
        // Filled in below from the row's own id, so a reference is never reused.
        ref: "",
        title: input.title.slice(0, 250),
        owner: input.owner,
        fixKey: input.fixKey ?? null,
        dueAt: input.dueAt ?? null,
        notes: input.notes ?? null,
        auto: input.auto ?? false,
        createdAt: now,
        createdBy: input.createdBy,
      })
      .returning()
      .get();
    const row = tx
      .update(remediations)
      .set({ ref: `REM-${String(inserted.id).padStart(4, "0")}` })
      .where(eq(remediations.id, inserted.id))
      .returning()
      .get();
    for (const vulnerabilityId of input.vulnerabilityIds) {
      tx.insert(remediationVulns).values({ remediationId: row.id, vulnerabilityId, addedAt: now }).onConflictDoNothing().run();
    }
    return row;
  });
}

/** Text of the Jira issue: what to do, to which machines, by when. */
export function describeItem(item: RemediationRow, now = new Date()): { description: string; labels: string[] } {
  const db = getDb();
  const t = now.getTime();
  const vulns = db.all<{ name: string; severity: number; kev: number; cves: string; solution: string | null; open: number }>(
    sql`SELECT v.name AS name, v.severity AS severity, v.kev AS kev, v.cves AS cves, v.solution AS solution,
          (SELECT count(*) FROM finding f WHERE f.vulnerabilityId = v.id AND f.state != 'fixed') AS open
        FROM remediation_vuln rv JOIN vulnerability v ON v.id = rv.vulnerabilityId
        WHERE rv.remediationId = ${item.id} ORDER BY v.kev DESC, v.severity DESC, v.name`,
  );
  const hosts = db.all<{ hostname: string; ip: string | null }>(
    sql`SELECT DISTINCT a.hostname AS hostname, a.ip AS ip FROM remediation_vuln rv
        JOIN finding f ON f.vulnerabilityId = rv.vulnerabilityId AND f.state != 'fixed' AND NOT ${exceptedSql(t)}
        JOIN asset a ON a.id = f.assetId WHERE rv.remediationId = ${item.id} ORDER BY a.hostname`,
  );
  const anyKev = vulns.some((v) => v.kev === 1);
  const lines = [item.title];
  if (anyKev) lines.push("Includes a vulnerability known to be exploited in the wild (CISA KEV).");
  if (item.dueAt) lines.push(`Remediation due: ${formatDate(item.dueAt)}`);

  const fixes = [...new Set(vulns.map((v) => v.solution).filter((s): s is string => Boolean(s)))];
  if (fixes.length) {
    lines.push("", "What to do:");
    for (const fix of fixes.slice(0, 5)) lines.push(fixes.length > 1 ? `- ${fix}` : fix);
    if (fixes.length > 5) lines.push(`… and ${fixes.length - 5} more. See the link below.`);
  }
  lines.push("", `Covers ${vulns.length} vulnerabilit${vulns.length === 1 ? "y" : "ies"}:`);
  for (const v of vulns.slice(0, 15)) {
    const cves = (JSON.parse(v.cves || "[]") as string[]).slice(0, 3).join(", ");
    lines.push(`- ${v.name} (${SEVERITY_LABEL[toSeverity(v.severity)]}${cves ? `; ${cves}` : ""})`);
  }
  if (vulns.length > 15) lines.push(`… and ${vulns.length - 15} more.`);
  lines.push("", `Affected devices (${hosts.length}):`);
  for (const h of hosts.slice(0, 50)) lines.push(`- ${h.hostname}${h.ip ? ` (${h.ip})` : ""}`);
  if (hosts.length > 50) lines.push(`… and ${hosts.length - 50} more. See the link below for the full list.`);
  lines.push(
    "",
    "This issue is closed in SecAnalyst only when the scanner no longer reports the problem.",
    `Raised from SecAnalyst: ${getEnv().APP_BASE_URL.replace(/\/$/, "")}/vulnerabilities/remediation/${item.id}`,
  );
  return { description: lines.join("\n"), labels: ["security", "vulnerability", ...(anyKev ? ["kev"] : [])] };
}

/** Raise the Jira issue for an item and record it. Throws if Jira refuses. */
export async function raiseIssue(item: RemediationRow, actor: string, jiraAccountId?: string | null) {
  const { description, labels } = describeItem(item);
  const issue = await createIssue({
    summary: `[Security] ${item.title}`,
    description,
    labels,
    dueDate: item.dueAt,
    assigneeAccountId: jiraAccountId ?? null,
  });
  getDb()
    .update(remediations)
    .set({ jiraKey: issue.key, jiraUrl: issue.url, jiraStatus: "To Do", jiraStatusCategory: "new", jiraSyncedAt: new Date() })
    .where(eq(remediations.id, item.id))
    .run();
  audit(actor, "jira.issue_created", issue.key, { remediation: item.ref, demo: issue.demo });
  return issue;
}

/** Comment on an item's Jira issue. Placeholder issues are skipped. Never throws. */
async function comment(item: RemediationRow, text: string): Promise<void> {
  if (!item.jiraKey || isPlaceholderIssue(item.jiraKey)) return;
  try {
    await addComment(item.jiraKey, text);
  } catch (error) {
    console.error(`jira comment on ${item.jiraKey} failed:`, error instanceof Error ? error.message : error);
  }
}

// ── Automation ─────────────────────────────────────────────────────────

/**
 * Add newly found vulnerabilities to the live item that already covers
 * their product, so "Update Google Chrome" keeps covering Chrome.
 */
async function attachToExisting(now: Date): Promise<number> {
  const db = getDb();
  const items = db
    .select()
    .from(remediations)
    .where(sql`${remediations.fixKey} IS NOT NULL AND ${remediations.status} IN ${ACTIVE_SQL}`)
    .all();
  let attached = 0;
  for (const item of items) {
    const fresh = unassignedVulns(item.fixKey as string);
    if (fresh.length === 0) continue;
    for (const v of fresh) {
      db.insert(remediationVulns).values({ remediationId: item.id, vulnerabilityId: v.id, addedAt: now }).onConflictDoNothing().run();
    }
    attached += fresh.length;
    // A newly covered vulnerability can bring the deadline forward, never push it back.
    const due = earliestDue(fresh.map((v) => v.id), now);
    if (due && (!item.dueAt || due < item.dueAt)) {
      db.update(remediations).set({ dueAt: due }).where(eq(remediations.id, item.id)).run();
    }
    // The fix was reported as applied, but there is more to do.
    if (item.status === "awaiting_scan") {
      db.update(remediations).set({ status: "in_progress" }).where(eq(remediations.id, item.id)).run();
    }
    await comment(item, `Now also covers: ${fresh.map((v) => v.name).join("; ")}.`);
  }
  return attached;
}

export type AutoCandidate = { fixKey: string | null; title: string; vulnerabilityIds: number[] };

/** What the automation rules would raise right now. Pure given its inputs. */
export function planAutoItems(
  unassigned: ReturnType<typeof unassignedVulns>,
  policy: Pick<AutoPolicy, "kev" | "minSeverity">,
): AutoCandidate[] {
  const qualifies = (v: { severity: number; kev: number }) =>
    (policy.kev && v.kev === 1) || (policy.minSeverity > 0 && v.severity >= policy.minSeverity);
  const plan: AutoCandidate[] = [];
  const seen = new Set<string>();
  for (const v of unassigned) {
    if (!qualifies(v)) continue;
    if (!v.product) {
      plan.push({ fixKey: null, title: v.name, vulnerabilityIds: [v.id] });
      continue;
    }
    const key = fixKeyOf(v.product);
    if (seen.has(key)) continue;
    seen.add(key);
    // One update clears every open vulnerability in the product, so cover them all.
    const all = unassigned.filter((u) => u.product && fixKeyOf(u.product) === key);
    plan.push({ fixKey: key, title: `Update ${v.product}`, vulnerabilityIds: all.map((u) => u.id) });
  }
  return plan;
}

async function autoRaise(now: Date, actor: string, policy: AutoPolicy): Promise<{ raised: number; waiting: number }> {
  if (!policy.enabled) return { raised: 0, waiting: 0 };
  const plan = planAutoItems(unassignedVulns(), policy);
  const batch = plan.slice(0, Math.max(1, policy.maxPerRun));
  for (const candidate of batch) {
    const { owner, jiraAccountId, rule } = resolveOwner(candidate.vulnerabilityIds);
    const item = createItem(
      {
        ...candidate,
        owner,
        dueAt: earliestDue(candidate.vulnerabilityIds, now),
        auto: true,
        createdBy: "Automation",
      },
      now,
    );
    audit(actor, "remediation.auto_created", item.ref, {
      title: item.title,
      vulnerabilities: candidate.vulnerabilityIds.length,
      owner,
      rule: rule ? `${rule.field}: ${rule.pattern}` : "default owner",
    });
    if (policy.jira) {
      try {
        await raiseIssue(item, actor, jiraAccountId);
      } catch (error) {
        // The item stands; the issue can be raised from its page.
        console.error(`jira issue for ${item.ref} failed:`, error instanceof Error ? error.message : error);
      }
    }
  }
  return { raised: batch.length, waiting: plan.length - batch.length };
}

/**
 * Bring every live item's status in line with the scanner and Jira, and
 * send reminders. The scanner has the last word: an item is done only when
 * nothing it covers is still open.
 */
async function reconcile(now: Date, actor: string, policy: AutoPolicy) {
  const db = getDb();
  const t = now.getTime();
  const remaining = remainingByItem(now);
  const items = db.select().from(remediations).where(sql`${remediations.status} IN ${ACTIVE_SQL}`).all();
  let verified = 0;
  let reminded = 0;

  for (const item of items) {
    const left = remaining.get(item.id) ?? { links: 0, findings: 0, devices: 0 };
    const jiraDone = item.jiraKey != null && item.jiraStatusCategory === "done";

    if (left.links > 0 && left.findings === 0) {
      db.update(remediations).set({ status: "done", verifiedAt: now }).where(eq(remediations.id, item.id)).run();
      audit(actor, "remediation.verified", item.ref, { title: item.title });
      if (!jiraDone) await comment(item, "The scanner no longer reports this on any device. This issue can be closed.");
      verified++;
      continue;
    }

    if (jiraDone && item.status !== "awaiting_scan") {
      db.update(remediations)
        .set({ status: "awaiting_scan", jiraDoneAt: item.jiraDoneAt ?? now })
        .where(eq(remediations.id, item.id))
        .run();
      continue;
    }
    if (!jiraDone && item.status === "awaiting_scan" && item.jiraDoneAt) {
      // Reopened in Jira.
      db.update(remediations).set({ status: "in_progress", jiraDoneAt: null }).where(eq(remediations.id, item.id)).run();
      continue;
    }
    if (item.status === "open" && item.jiraStatusCategory === "indeterminate") {
      db.update(remediations).set({ status: "in_progress" }).where(eq(remediations.id, item.id)).run();
    }

    // Reminders go to the Jira issue, once each, and only while the fix is outstanding.
    if (!item.jiraKey || !item.dueAt || item.status === "awaiting_scan") continue;
    const dueIn = item.dueAt.getTime() - t;
    const devices = `${left.devices} device${left.devices === 1 ? "" : "s"} still affected`;
    if (dueIn < 0 && !item.remindedBreachAt) {
      await comment(item, `This is now past its remediation deadline (${formatDate(item.dueAt)}). ${devices}.`);
      db.update(remediations).set({ remindedBreachAt: now }).where(eq(remediations.id, item.id)).run();
      reminded++;
    } else if (dueIn >= 0 && dueIn <= policy.remindDays * DAY_MS && !item.remindedSoonAt) {
      await comment(item, `Reminder: this is due on ${formatDate(item.dueAt)}. ${devices}.`);
      db.update(remediations).set({ remindedSoonAt: now }).where(eq(remediations.id, item.id)).run();
      reminded++;
    }
  }
  return { verified, reminded };
}

export type AutomationSummary = { attached: number; raised: number; waiting: number; verified: number; reminded: number };

/** Run after every scanner or Jira sync. Safe to run at any time. */
export async function runRemediationAutomation(now = new Date(), actor = "automation"): Promise<AutomationSummary> {
  const policy = getAutoPolicy();
  const attached = await attachToExisting(now);
  const { raised, waiting } = await autoRaise(now, actor, policy);
  const { verified, reminded } = await reconcile(now, actor, policy);
  return { attached, raised, waiting, verified, reminded };
}

/** For Settings: what switching automation on (or the next run) would raise. */
export function previewAuto(policy: AutoPolicy = getAutoPolicy()): { items: number; vulnerabilities: number } {
  const plan = planAutoItems(unassignedVulns(), policy);
  return { items: plan.length, vulnerabilities: plan.reduce((n, p) => n + p.vulnerabilityIds.length, 0) };
}
