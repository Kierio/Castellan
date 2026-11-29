import "server-only";
import { eq, sql } from "drizzle-orm";
import { requireUser } from "@/server/auth/guard";
import { getDb } from "@/server/db/client";
import { controls, frameworks } from "@/server/db/schema";
import { compliancePercent, emptyCounts, type ControlStatus } from "@/server/domain/compliance";

export async function listFrameworks() {
  await requireUser();
  const db = getDb();
  const all = db.select().from(frameworks).orderBy(frameworks.sort).all();
  const rows = db.all<{ frameworkSlug: string; status: ControlStatus; n: number }>(
    sql`SELECT frameworkSlug, status, count(*) AS n FROM control GROUP BY frameworkSlug, status`,
  );
  return all.map((fw) => {
    const counts = emptyCounts();
    for (const r of rows) if (r.frameworkSlug === fw.slug) counts[r.status] = r.n;
    const total = counts.not_started + counts.partial + counts.implemented + counts.not_applicable;
    return { ...fw, counts, total, percent: compliancePercent(counts) };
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
  return { framework, groups, counts, total: rows.length, percent: compliancePercent(counts) };
}
