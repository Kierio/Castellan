import "server-only";
import { and, eq, inArray, lt, sql } from "drizzle-orm";
import { SOURCE_LABEL, type ScannerId } from "@/lib/connectors-meta";
import { audit } from "@/server/audit";
import { getDb } from "@/server/db/client";
import { exceptions, findings, remediationVulns, remediations, vulnerabilities } from "@/server/db/schema";
import { getEnv } from "@/server/env";
import { clearAssetSource, createAssetUpserter, retireUnseenAssets, type AssetInput } from "./assets";
import type { SyncSummary } from "./types";

// The vulnerability scanners (Tenable, Qualys) differ in their APIs but feed
// the same tables. Each connector maps its payload to the shapes below and
// hands them to applyScan(). Only one scanner is in use at a time.

export type ScannedVulnerability = {
  /** The scanner's own ID: a Tenable plugin ID or a Qualys QID. */
  externalId: string;
  name: string;
  /** 1 low · 2 medium · 3 high · 4 critical */
  severity: number;
  cvss: number | null;
  /** Tenable VPR (0–10) or Qualys QDS (0–100). */
  vendorScore: number | null;
  cves: string[];
  family: string | null;
  synopsis: string | null;
  solution: string | null;
  exploitAvailable: boolean;
  /** Product the fix applies to, when it can be told. */
  product: string | null;
};

export type ScannedFinding = {
  asset: AssetInput;
  vulnerability: ScannedVulnerability;
  port: number;
  protocol: string;
  state: "open" | "reopened" | "fixed";
  firstSeen: Date;
  lastSeen: Date;
  fixedAt: Date | null;
};

export type ScanPayload = { assets: AssetInput[]; findings: ScannedFinding[] };

/** The scanner chosen in the environment (VULN_SCANNER). */
export function activeScanner(): ScannerId {
  return getEnv().vulnScanner;
}

/**
 * Write one complete scan result. Findings are matched on vulnerability,
 * asset, port and protocol, so a re-sync updates rows instead of adding them.
 * `payload` must be a full picture of what is currently open: anything open
 * in the database that it does not mention is treated as gone.
 */
export function applyScan(source: ScannerId, payload: ScanPayload, now: Date): SyncSummary {
  const db = getDb();
  return db.transaction((tx) => {
    const upsertAsset = createAssetUpserter(tx, source, now);
    let assetCount = 0;
    for (const asset of payload.assets) {
      if (upsertAsset(asset) != null) assetCount++;
    }

    const vulnIds = new Map(
      tx
        .select({ id: vulnerabilities.id, externalId: vulnerabilities.externalId })
        .from(vulnerabilities)
        .where(eq(vulnerabilities.source, source))
        .all()
        .map((v) => [v.externalId, v.id]),
    );
    const refreshed = new Set<string>();
    let open = 0;
    let fixed = 0;

    for (const m of payload.findings) {
      const assetId = upsertAsset(m.asset);
      if (assetId == null) continue;

      const key = m.vulnerability.externalId;
      let vulnerabilityId = vulnIds.get(key);
      if (vulnerabilityId == null) {
        vulnerabilityId = tx
          .insert(vulnerabilities)
          .values({ source, ...m.vulnerability })
          .returning({ id: vulnerabilities.id })
          .get().id;
        vulnIds.set(key, vulnerabilityId);
      } else if (!refreshed.has(key)) {
        tx.update(vulnerabilities).set(m.vulnerability).where(eq(vulnerabilities.id, vulnerabilityId)).run();
      }
      refreshed.add(key);

      tx.insert(findings)
        .values({
          vulnerabilityId,
          assetId,
          port: m.port,
          protocol: m.protocol,
          state: m.state,
          firstSeen: m.firstSeen,
          lastSeen: now,
          fixedAt: m.fixedAt,
        })
        .onConflictDoUpdate({
          target: [findings.vulnerabilityId, findings.assetId, findings.port, findings.protocol],
          set: {
            state: m.state,
            // Keep the earliest date we have ever seen: the SLA clock must not reset.
            firstSeen: sql`min(${findings.firstSeen}, excluded.firstSeen)`,
            lastSeen: now,
            fixedAt: m.fixedAt,
          },
        })
        .run();
      if (m.state === "fixed") fixed++;
      else open++;
    }

    // Open findings missing from a full result no longer exist in the scanner
    // (asset deleted or aged out), so they are removed rather than left open.
    const stale = tx
      .delete(findings)
      .where(
        and(
          inArray(findings.state, ["open", "reopened"]),
          lt(findings.lastSeen, now),
          sql`${findings.vulnerabilityId} IN (SELECT id FROM vulnerability WHERE source = ${source})`,
        ),
      )
      .run().changes;

    retireUnseenAssets(tx, source, now);
    return { assets: assetCount, open, fixed, removed: stale };
  });
}

/**
 * Remove everything one scanner wrote. Exceptions go with their
 * vulnerabilities. Remediation items that covered only this scanner's
 * vulnerabilities go too, unless `keepRemediations` is set (used when one
 * live scanner replaces another and the items have been carried across).
 */
export function purgeScanner(source: ScannerId, options: { keepRemediations?: boolean } = {}) {
  const db = getDb();
  db.transaction((tx) => {
    const mine = sql`SELECT id FROM vulnerability WHERE source = ${source}`;
    const touched = tx.all<{ id: number }>(
      sql`SELECT DISTINCT remediationId AS id FROM remediation_vuln WHERE vulnerabilityId IN (${mine})`,
    );
    tx.delete(vulnerabilities).where(eq(vulnerabilities.source, source)).run();
    if (!options.keepRemediations && touched.length > 0) {
      tx.run(
        sql`DELETE FROM remediation WHERE id IN (${sql.join(touched.map((r) => sql`${r.id}`), sql`, `)})
            AND NOT EXISTS (SELECT 1 FROM remediation_vuln rv WHERE rv.remediationId = remediation.id)`,
      );
    }
    clearAssetSource(tx, source);
  });
}

export type HandoverSummary = {
  remediationsRelinked: number;
  remediationsUnmatched: number;
  exceptionsCarried: number;
  exceptionsUnmatched: number;
  firstSeenKept: number;
};

/**
 * One live scanner replaces another. Before the old scanner's data is
 * removed, carry across what people recorded against it, matching
 * vulnerabilities by CVE:
 *  - remediation items are linked to the matching vulnerabilities;
 *  - exceptions are copied onto them;
 *  - findings keep the earlier first-seen date, so changing scanner does not
 *    restart anyone's remediation deadline.
 * Anything that cannot be matched is written to the audit log, never
 * dropped silently. Call this only after the new scanner has synced.
 */
export function handoverScanner(from: ScannerId, to: ScannerId, actor: string): HandoverSummary {
  const db = getDb();
  const summary: HandoverSummary = {
    remediationsRelinked: 0,
    remediationsUnmatched: 0,
    exceptionsCarried: 0,
    exceptionsUnmatched: 0,
    firstSeenKept: 0,
  };

  db.transaction((tx) => {
    const all = tx
      .select({ id: vulnerabilities.id, source: vulnerabilities.source, name: vulnerabilities.name, cves: vulnerabilities.cves })
      .from(vulnerabilities)
      .where(inArray(vulnerabilities.source, [from, to]))
      .all();
    const byCve = new Map<string, number[]>();
    for (const v of all.filter((v) => v.source === to)) {
      for (const cve of v.cves) byCve.set(cve, [...(byCve.get(cve) ?? []), v.id]);
    }
    const matchesOf = new Map<number, number[]>();
    for (const v of all.filter((v) => v.source === from)) {
      matchesOf.set(v.id, [...new Set(v.cves.flatMap((cve) => byCve.get(cve) ?? []))]);
    }
    const nameOf = new Map(all.map((v) => [v.id, v.name]));

    // Deadlines: the same weakness on the same machine keeps its original clock.
    for (const [oldId, newIds] of matchesOf) {
      for (const newId of newIds) {
        summary.firstSeenKept += tx.run(
          sql`UPDATE finding SET firstSeen = (SELECT min(o.firstSeen) FROM finding o WHERE o.vulnerabilityId = ${oldId} AND o.assetId = finding.assetId)
              WHERE vulnerabilityId = ${newId}
                AND EXISTS (SELECT 1 FROM finding o WHERE o.vulnerabilityId = ${oldId} AND o.assetId = finding.assetId AND o.firstSeen < finding.firstSeen)`,
        ).changes;
      }
    }

    // Remediation items.
    const links = tx
      .select()
      .from(remediationVulns)
      .where(inArray(remediationVulns.vulnerabilityId, [...matchesOf.keys(), -1]))
      .all();
    const byItem = new Map<number, number[]>();
    for (const link of links) byItem.set(link.remediationId, [...(byItem.get(link.remediationId) ?? []), link.vulnerabilityId]);
    for (const [remediationId, oldIds] of byItem) {
      const targets = [...new Set(oldIds.flatMap((id) => matchesOf.get(id) ?? []))];
      let linked = 0;
      for (const vulnerabilityId of targets) {
        // A vulnerability belongs to at most one active item.
        const taken = tx.get<{ n: number }>(
          sql`SELECT count(*) AS n FROM remediation_vuln rv JOIN remediation r ON r.id = rv.remediationId
              WHERE rv.vulnerabilityId = ${vulnerabilityId} AND r.id != ${remediationId} AND r.status IN ('open', 'in_progress', 'awaiting_scan')`,
        );
        if ((taken?.n ?? 0) > 0) continue;
        tx.insert(remediationVulns).values({ remediationId, vulnerabilityId, addedAt: new Date() }).onConflictDoNothing().run();
        linked++;
      }
      const item = tx.select().from(remediations).where(eq(remediations.id, remediationId)).get();
      if (linked > 0) {
        summary.remediationsRelinked++;
      } else if (item) {
        summary.remediationsUnmatched++;
        const note = `Scanner changed from ${SOURCE_LABEL[from]} to ${SOURCE_LABEL[to]}: no matching vulnerability was found, so this item is no longer tracked against scan results.`;
        tx.update(remediations)
          .set({ notes: item.notes ? `${item.notes}\n${note}` : note })
          .where(eq(remediations.id, remediationId))
          .run();
        audit(actor, "scanner.remediation_unmatched", item.ref, { title: item.title, from, to });
      }
    }

    // Exceptions.
    const oldExceptions = tx
      .select()
      .from(exceptions)
      .where(inArray(exceptions.vulnerabilityId, [...matchesOf.keys(), -1]))
      .all();
    for (const e of oldExceptions) {
      const targets = matchesOf.get(e.vulnerabilityId) ?? [];
      if (targets.length === 0) {
        summary.exceptionsUnmatched++;
        audit(actor, "scanner.exception_not_carried", nameOf.get(e.vulnerabilityId) ?? String(e.vulnerabilityId), {
          from,
          to,
          approver: e.approver,
          justification: e.justification,
          expiresAt: e.expiresAt.toISOString(),
          revoked: e.revokedAt != null,
        });
        continue;
      }
      for (const vulnerabilityId of targets) {
        tx.insert(exceptions)
          .values({
            vulnerabilityId,
            assetId: e.assetId,
            justification: e.justification,
            approver: e.approver,
            expiresAt: e.expiresAt,
            riskId: e.riskId,
            createdAt: e.createdAt,
            createdBy: e.createdBy,
            revokedAt: e.revokedAt,
          })
          .run();
      }
      summary.exceptionsCarried++;
    }
  });

  purgeScanner(from, { keepRemediations: true });
  audit(actor, "scanner.handover", `${from} → ${to}`, summary);
  return summary;
}
