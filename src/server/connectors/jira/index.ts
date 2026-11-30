import "server-only";
import { and, eq, isNotNull, notInArray } from "drizzle-orm";
import { getDb } from "@/server/db/client";
import { remediations } from "@/server/db/schema";
import { getEnv } from "@/server/env";
import { httpJson } from "../http";
import type { Connector } from "../types";

const LABEL = "Jira";
const ALLOW = [".atlassian.net", "api.atlassian.com"];

function config() {
  const env = getEnv();
  const site = (env.JIRA_BASE_URL ?? "").replace(/\/$/, "");
  // Scoped service-account tokens are only accepted on the api.atlassian.com gateway.
  const api = env.JIRA_CLOUD_ID ? `https://api.atlassian.com/ex/jira/${env.JIRA_CLOUD_ID}` : site;
  const auth = Buffer.from(`${env.JIRA_EMAIL}:${env.JIRA_API_TOKEN}`).toString("base64");
  return { site, api, auth, project: env.JIRA_PROJECT_KEY as string, issueType: env.JIRA_ISSUE_TYPE };
}

function call<T>(path: string, init: { method?: "GET" | "POST"; body?: unknown } = {}) {
  const { api, auth } = config();
  return httpJson<T>(`${api}${path}`, {
    label: LABEL,
    allowHosts: ALLOW,
    headers: { Authorization: `Basic ${auth}` },
    ...init,
  });
}

/** Plain text → Atlassian Document Format, one paragraph per line. */
export function toAdf(text: string) {
  return {
    type: "doc",
    version: 1,
    content: text.split("\n").map((line) => ({
      type: "paragraph",
      content: line ? [{ type: "text", text: line }] : [],
    })),
  };
}

export type CreatedIssue = { key: string; url: string | null; demo: boolean };

export function isJiraConfigured(): boolean {
  const env = getEnv();
  return Boolean(env.JIRA_BASE_URL && env.JIRA_EMAIL && env.JIRA_API_TOKEN && env.JIRA_PROJECT_KEY);
}

/**
 * Create an issue. While Jira is not connected this returns a clearly marked
 * placeholder key so the workflow can still be explored end to end.
 */
export async function createIssue(input: {
  summary: string;
  description: string;
  labels: string[];
  dueDate?: Date | null;
  /** Atlassian account ID of the assignee, from an owner rule. */
  assigneeAccountId?: string | null;
}): Promise<CreatedIssue> {
  if (!isJiraConfigured()) {
    const n = getDb().select({ id: remediations.id }).from(remediations).where(isNotNull(remediations.jiraKey)).all().length;
    return { key: `DEMO-${101 + n}`, url: null, demo: true };
  }
  const { site, project, issueType } = config();
  const fields: Record<string, unknown> = {
    project: { key: project },
    summary: input.summary.slice(0, 250),
    issuetype: { name: issueType },
    description: toAdf(input.description),
    labels: input.labels,
  };
  if (input.dueDate) {
    const d = input.dueDate;
    fields.duedate = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  }
  if (input.assigneeAccountId) fields.assignee = { accountId: input.assigneeAccountId };
  const created = await call<{ key: string }>("/rest/api/3/issue", { method: "POST", body: { fields } });
  return { key: created.key, url: `${site}/browse/${created.key}`, demo: false };
}

/** Placeholder keys are handed out while Jira is not connected. Nothing is ever sent for them. */
export function isPlaceholderIssue(key: string): boolean {
  return key.startsWith("DEMO-") || !isJiraConfigured();
}

/** Add a comment to an issue (reminders, "now also covers", "scanner confirms fixed"). */
export async function addComment(key: string, text: string): Promise<void> {
  if (isPlaceholderIssue(key)) return;
  await call(`/rest/api/3/issue/${encodeURIComponent(key)}/comment`, { method: "POST", body: { body: toAdf(text) } });
}

type SearchResult = {
  issues?: { key: string; fields?: { status?: { name?: string; statusCategory?: { key?: string } } } }[];
  nextPageToken?: string;
};

async function fetchStatuses(keys: string[]) {
  const out = new Map<string, { name: string; category: string }>();
  for (let i = 0; i < keys.length; i += 50) {
    const batch = keys.slice(i, i + 50);
    let nextPageToken: string | undefined;
    do {
      const page: SearchResult = await call<SearchResult>("/rest/api/3/search/jql", {
        method: "POST",
        body: {
          jql: `key in (${batch.map((k) => `"${k.replace(/[^A-Za-z0-9_-]/g, "")}"`).join(",")})`,
          fields: ["status"],
          maxResults: 100,
          ...(nextPageToken ? { nextPageToken } : {}),
        },
      });
      for (const issue of page.issues ?? []) {
        out.set(issue.key, {
          name: issue.fields?.status?.name ?? "Unknown",
          category: issue.fields?.status?.statusCategory?.key ?? "new",
        });
      }
      nextPageToken = page.nextPageToken;
    } while (nextPageToken);
  }
  return out;
}

/** Jira status category → local remediation status. */
export function localStatusFor(category: string): "open" | "in_progress" | "done" {
  if (category === "done") return "done";
  if (category === "indeterminate") return "in_progress";
  return "open";
}

export const jira: Connector = {
  id: "jira",
  intervalMinutes: 15,
  hasDemo: true,
  isConfigured: isJiraConfigured,
  async test() {
    const { project } = config();
    const p = await call<{ name?: string }>(`/rest/api/3/project/${encodeURIComponent(project)}`);
    return `Connected. Issues will be created in "${p.name ?? project}".`;
  },
  async sync(mode, { now }) {
    const db = getDb();
    const linked = db
      .select()
      .from(remediations)
      .where(and(isNotNull(remediations.jiraKey), notInArray(remediations.status, ["done", "cancelled"])))
      .all();
    if (linked.length === 0) return { checked: 0, updated: 0 };

    // This sync only records where each issue stands in Jira. What that means
    // for the remediation item is decided afterwards, against the scanner,
    // by runRemediationAutomation(): Jira saying "done" is not enough.
    let updated = 0;
    if (mode === "demo") {
      // Placeholder issues move to "In Progress" after an hour so the status
      // sync is visible without a real Jira site.
      for (const r of linked) {
        const next = now.getTime() - r.createdAt.getTime() > 3_600_000 ? "In Progress" : "To Do";
        if (r.jiraStatus === next) continue;
        db.update(remediations)
          .set({ jiraStatus: next, jiraStatusCategory: next === "To Do" ? "new" : "indeterminate", jiraSyncedAt: now })
          .where(eq(remediations.id, r.id))
          .run();
        updated++;
      }
      return { checked: linked.length, updated };
    }

    const statuses = await fetchStatuses(
      linked.map((r) => r.jiraKey as string).filter((key) => !key.startsWith("DEMO-")),
    );
    for (const r of linked) {
      const s = statuses.get(r.jiraKey as string);
      if (!s) continue;
      if (s.name !== r.jiraStatus || s.category !== r.jiraStatusCategory) updated++;
      db.update(remediations)
        .set({ jiraStatus: s.name, jiraStatusCategory: s.category, jiraSyncedAt: now })
        .where(eq(remediations.id, r.id))
        .run();
    }
    return { checked: linked.length, updated };
  },
};
