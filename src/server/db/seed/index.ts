import "server-only";
import { eq } from "drizzle-orm";
import { getDb } from "@/server/db/client";
import {
  controls,
  frameworks,
  incidentEvents,
  incidents,
  playbooks,
  risks,
  taskTemplates,
} from "@/server/db/schema";
import { getSetting, setSetting } from "@/server/settings";
import { PLAYBOOK_SEEDS, RISK_SEEDS, TASK_SEEDS } from "./content";
import { FRAMEWORK_SEEDS } from "./frameworks";
import { defaultMeasureFor, defaultTaskFor, suggestTheme } from "./themes";

const DAY = 86_400_000;

const THEMES_FLAG = "seed.themes.v1";

/**
 * Give each control a topic, and a starting measure and task where one is
 * plain evidence for it. Runs once per database: after that the links are
 * yours, and one you clear is never put back.
 */
function suggestThemesOnce() {
  if (getSetting(THEMES_FLAG, false)) return;
  const db = getDb();
  const taskIds = new Map(
    db
      .select({ id: taskTemplates.id, slug: taskTemplates.slug })
      .from(taskTemplates)
      .all()
      .map((t) => [t.slug, t.id]),
  );
  db.transaction((tx) => {
    for (const control of tx.select().from(controls).all()) {
      const theme = control.theme ?? suggestTheme(control.title, control.grp, control.frameworkSlug, control.ref);
      const taskSlug = defaultTaskFor(control.frameworkSlug, control.ref, theme);
      const next = {
        theme,
        measure: control.measure ?? defaultMeasureFor(control.frameworkSlug, control.ref, theme),
        taskTemplateId: control.taskTemplateId ?? (taskSlug ? (taskIds.get(taskSlug) ?? null) : null),
      };
      if (next.theme === control.theme && next.measure === control.measure && next.taskTemplateId === control.taskTemplateId) {
        continue;
      }
      tx.update(controls).set(next).where(eq(controls.id, control.id)).run();
    }
  });
  setSetting(THEMES_FLAG, true);
}

/**
 * Idempotent. Reference content (frameworks, playbooks, task templates) is
 * refreshed on every start without touching what you have recorded against
 * it. Sample records are inserted once and can be removed from Settings.
 */
export function runSeeds(now = new Date()) {
  const db = getDb();
  db.transaction((tx) => {
    FRAMEWORK_SEEDS.forEach((fw, fwIndex) => {
      const meta = { name: fw.name, version: fw.version, description: fw.description, sort: fwIndex };
      tx.insert(frameworks)
        .values({ slug: fw.slug, ...meta })
        .onConflictDoUpdate({ target: frameworks.slug, set: meta })
        .run();
      let sort = 0;
      for (const group of fw.groups) {
        for (const [ref, title] of group.controls) {
          sort++;
          tx.insert(controls)
            .values({ frameworkSlug: fw.slug, ref, title, grp: group.name, sort })
            .onConflictDoUpdate({
              target: [controls.frameworkSlug, controls.ref],
              set: { title, grp: group.name, sort },
            })
            .run();
        }
      }
    });

    for (const p of PLAYBOOK_SEEDS) {
      const data = { name: p.name, summary: p.summary, steps: p.steps };
      tx.insert(playbooks)
        .values({ slug: p.slug, ...data })
        .onConflictDoUpdate({ target: playbooks.slug, set: data })
        .run();
    }

    for (const task of TASK_SEEDS) {
      tx.insert(taskTemplates)
        .values({
          slug: task.slug,
          title: task.title,
          description: task.description,
          cadence: task.cadence,
          category: task.category,
          link: task.link ?? null,
        })
        .onConflictDoNothing({ target: taskTemplates.slug })
        .run();
    }
  });

  suggestThemesOnce();

  if (getSetting("seed.samples", false)) return;
  db.transaction((tx) => {
    RISK_SEEDS.forEach((r, i) => {
      tx.insert(risks)
        .values({
          ...r,
          ref: `R-${String(i + 1).padStart(3, "0")}`,
          owner: "Security Analyst",
          status: "treating",
          reviewAt: new Date(now.getTime() + (30 + i * 9) * DAY),
          createdAt: now,
          updatedAt: now,
          isSample: true,
        })
        .run();
    });

    const opened = new Date(now.getTime() - 24 * DAY);
    const incident = tx
      .insert(incidents)
      .values({
        ref: `INC-${opened.getFullYear()}-001`,
        title: "Sample: credential phishing campaign targeting Finance",
        severity: 3,
        type: "phishing",
        status: "closed",
        lead: "Security Analyst",
        openedAt: opened,
        closedAt: new Date(opened.getTime() + 2 * DAY),
        summary:
          "Six people in Finance received a fake invoice-portal email. Two entered credentials. Both accounts were reset within the hour and no misuse was found.",
        rootCause: "Lookalike domain passed email authentication; link was not yet classified as malicious.",
        lessons: "Enable impersonation protection for Finance. Add the payment-change verification step to the finance procedure.",
        playbookSlug: "phishing",
        playbookProgress: Object.fromEntries(
          Array.from({ length: 10 }, (_, i) => [String(i), { at: opened.getTime() + (i + 1) * 3_600_000, by: "Security Analyst" }]),
        ),
        isSample: true,
      })
      .returning({ id: incidents.id })
      .get();
    const events: [number, "note" | "action" | "status", string][] = [
      [0.5, "note", "User reported a suspicious invoice email via the Report button."],
      [1, "action", "Message purged from 6 mailboxes. Sender domain and URL blocked."],
      [1.5, "action", "Two users confirmed entering credentials. Passwords reset, sessions revoked, MFA re-registered."],
      [4, "note", "No inbox rules, forwarding or unfamiliar sign-ins on either account."],
      [26, "status", "Contained. Monitoring both accounts for seven days."],
      [48, "status", "Closed. No further activity."],
    ];
    for (const [hours, kind, note] of events) {
      tx.insert(incidentEvents)
        .values({
          incidentId: incident.id,
          at: new Date(opened.getTime() + hours * 3_600_000),
          author: "Security Analyst",
          kind,
          note,
        })
        .run();
    }
  });
  setSetting("seed.samples", true);
}
