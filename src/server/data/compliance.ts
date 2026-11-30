import "server-only";
import { and, eq, ne, sql } from "drizzle-orm";
import { requireUser } from "@/server/auth/guard";
import { getDb } from "@/server/db/client";
import { controlEvidence, controls, frameworks, taskTemplates } from "@/server/db/schema";
import { THEMES } from "@/server/db/seed/themes";
import {
  compliancePercent,
  emptyCounts,
  isDrifting,
  weakestStatus,
  type ComplianceCounts,
  type ControlStatus,
} from "@/server/domain/compliance";
import { evaluateMeasures, getMeasure, MEASURES, type MeasureReading } from "@/server/domain/measures";

export async function listFrameworks() {
  await requireUser();
  const db = getDb();
  const all = db.select().from(frameworks).orderBy(frameworks.sort).all();
  const rows = db.all<{ frameworkSlug: string; status: ControlStatus; n: number }>(
    sql`SELECT frameworkSlug, status, count(*) AS n FROM control GROUP BY frameworkSlug, status`,
  );
  // Drift only applies to controls recorded as in place, so on a new
  // database nothing is evaluated here.
  const inPlace = db
    .select({ frameworkSlug: controls.frameworkSlug, measure: controls.measure })
    .from(controls)
    .where(sql`${controls.status} = 'implemented' AND ${controls.measure} IS NOT NULL`)
    .all();
  const readings = evaluateMeasures(db, new Date(), inPlace.map((c) => c.measure));

  return all.map((fw) => {
    const counts = emptyCounts();
    for (const r of rows) if (r.frameworkSlug === fw.slug) counts[r.status] = r.n;
    const total = counts.not_started + counts.partial + counts.implemented + counts.not_applicable;
    const drifting = inPlace.filter(
      (c) => c.frameworkSlug === fw.slug && readings.get(c.measure as string)?.met === false,
    ).length;
    return { ...fw, counts, total, percent: compliancePercent(counts), drifting };
  });
}

export async function getFramework(slug: string) {
  await requireUser();
  const db = getDb();
  const framework = db.select().from(frameworks).where(eq(frameworks.slug, slug)).get();
  if (!framework) return null;
  const rows = db.select().from(controls).where(eq(controls.frameworkSlug, slug)).orderBy(controls.sort).all();
  const counts = emptyCounts();
  const groups: { name: string; controls: typeof rows }[] = [];
  for (const row of rows) {
    counts[row.status]++;
    const last = groups[groups.length - 1];
    if (last && last.name === row.grp) last.controls.push(row);
    else groups.push({ name: row.grp, controls: [row] });
  }

  const readings = Object.fromEntries(evaluateMeasures(db, new Date(), rows.map((r) => r.measure))) as Record<
    string,
    MeasureReading
  >;
  const driftingIds = rows
    .filter((r) => r.measure && isDrifting(r.status, readings[r.measure]?.met))
    .map((r) => r.id);
  const evidenceCounts: Record<number, number> = {};
  for (const e of db.all<{ controlId: number; n: number }>(
    sql`SELECT e.controlId AS controlId, count(*) AS n FROM control_evidence e JOIN control c ON c.id = e.controlId
        WHERE c.frameworkSlug = ${slug} GROUP BY e.controlId`,
  )) {
    evidenceCounts[e.controlId] = e.n;
  }

  return {
    framework,
    groups,
    counts,
    total: rows.length,
    percent: compliancePercent(counts),
    /** Current reading of every measure a control in this framework links to, by measure key. */
    readings,
    /** Controls recorded as in place whose linked measure is not met. */
    driftingIds,
    evidenceCounts,
  };
}

const measureMeta = (m: (typeof MEASURES)[number]) => ({
  key: m.key,
  label: m.label,
  description: m.description,
  targetLabel: m.targetLabel,
});

/** One control with its live reading, evidence log and equivalents in other frameworks. */
export async function getControl(slug: string, controlId: number) {
  await requireUser();
  const db = getDb();
  const framework = db.select().from(frameworks).where(eq(frameworks.slug, slug)).get();
  if (!framework || !Number.isInteger(controlId)) return null;
  const control = db
    .select()
    .from(controls)
    .where(and(eq(controls.id, controlId), eq(controls.frameworkSlug, slug)))
    .get();
  if (!control) return null;

  const measure = getMeasure(control.measure);
  const reading = measure ? measure.evaluate(db, new Date()) : null;
  const task = control.taskTemplateId
    ? (db.select().from(taskTemplates).where(eq(taskTemplates.id, control.taskTemplateId)).get() ?? null)
    : null;

  const evidence = db
    .select()
    .from(controlEvidence)
    .where(eq(controlEvidence.controlId, control.id))
    .orderBy(sql`${controlEvidence.at} DESC, ${controlEvidence.id} DESC`)
    .limit(200)
    .all();
  const evidenceTotal =
    db.get<{ n: number }>(sql`SELECT count(*) AS n FROM control_evidence WHERE controlId = ${control.id}`)?.n ?? 0;

  const related = control.theme
    ? db
        .select({
          id: controls.id,
          frameworkSlug: controls.frameworkSlug,
          frameworkName: frameworks.name,
          ref: controls.ref,
          title: controls.title,
          status: controls.status,
          owner: controls.owner,
        })
        .from(controls)
        .innerJoin(frameworks, eq(frameworks.slug, controls.frameworkSlug))
        .where(and(eq(controls.theme, control.theme), ne(controls.frameworkSlug, slug)))
        .orderBy(frameworks.sort, controls.sort)
        .all()
    : [];

  return {
    framework,
    control,
    theme: THEMES.find((t) => t.key === control.theme) ?? null,
    measure: measure ? measureMeta(measure) : null,
    reading,
    drifting: isDrifting(control.status, reading?.met),
    task,
    evidence,
    evidenceTotal,
    related,
    options: {
      themes: THEMES,
      measures: MEASURES.map(measureMeta),
      tasks: db
        .select({ id: taskTemplates.id, title: taskTemplates.title, cadence: taskTemplates.cadence, active: taskTemplates.active })
        .from(taskTemplates)
        .orderBy(
          sql`CASE ${taskTemplates.cadence} WHEN 'daily' THEN 1 WHEN 'weekly' THEN 2 WHEN 'monthly' THEN 3 WHEN 'quarterly' THEN 4 ELSE 5 END, ${taskTemplates.title}`,
        )
        .all(),
    },
  };
}

export type TopicCell = { total: number; counts: ComplianceCounts; weakest: ControlStatus | null };

/** Topics down the side, frameworks across: how each framework stands on the same subject. */
export async function getTopicMatrix() {
  await requireUser();
  const db = getDb();
  const all = db.select().from(frameworks).orderBy(frameworks.sort).all();
  const rows = db.all<{ theme: string | null; frameworkSlug: string; status: ControlStatus; n: number }>(
    sql`SELECT theme, frameworkSlug, status, count(*) AS n FROM control GROUP BY theme, frameworkSlug, status`,
  );

  const known = new Map(THEMES.map((t) => [t.key, t]));
  const keys: (string | null)[] = [
    ...THEMES.map((t) => t.key),
    // Topics set by hand that are not in the built-in list, then controls with none.
    ...[...new Set(rows.map((r) => r.theme))].filter((k): k is string => k != null && !known.has(k)).sort(),
    null,
  ];

  const topics = keys
    .map((key) => {
      const cells: Record<string, TopicCell> = {};
      let total = 0;
      for (const fw of all) {
        const counts = emptyCounts();
        for (const r of rows) if (r.theme === key && r.frameworkSlug === fw.slug) counts[r.status] = r.n;
        const n = counts.not_started + counts.partial + counts.implemented + counts.not_applicable;
        total += n;
        const present = (Object.keys(counts) as ControlStatus[]).filter((s) => counts[s] > 0);
        cells[fw.slug] = { total: n, counts, weakest: weakestStatus(present) };
      }
      return {
        key,
        label: key == null ? "No topic" : (known.get(key)?.label ?? key),
        description: key == null ? "Controls not linked to a topic." : (known.get(key)?.description ?? ""),
        cells,
        total,
      };
    })
    .filter((t) => t.total > 0);

  return { frameworks: all, topics };
}
