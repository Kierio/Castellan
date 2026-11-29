import "server-only";
import { sql } from "drizzle-orm";
import { getDb, type Db } from "@/server/db/client";
import { kevEntries, vulnerabilities } from "@/server/db/schema";
import { getEnv } from "@/server/env";
import { httpJson } from "../http";
import type { Connector } from "../types";

const LABEL = "CISA KEV";
const FEED = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

export type KevFeed = {
  catalogVersion?: string;
  count?: number;
  vulnerabilities?: {
    cveID?: string;
    vendorProject?: string;
    product?: string;
    vulnerabilityName?: string;
    dateAdded?: string;
    dueDate?: string;
    knownRansomwareCampaignUse?: string;
  }[];
};

export function mapKev(feed: KevFeed) {
  return (feed.vulnerabilities ?? [])
    .filter((v) => v.cveID)
    .map((v) => ({
      cve: (v.cveID as string).toUpperCase(),
      vendor: v.vendorProject ?? null,
      product: v.product ?? null,
      name: v.vulnerabilityName ?? null,
      dateAdded: v.dateAdded ?? null,
      dueDate: v.dueDate ?? null,
      ransomware: (v.knownRansomwareCampaignUse ?? "").toLowerCase() === "known",
    }));
}

/** Re-derive the KEV flag on every vulnerability from its CVE list. */
export function recomputeKevFlags(db: Pick<Db, "select" | "update" | "run"> = getDb()) {
  const kev = new Map(db.select().from(kevEntries).all().map((k) => [k.cve, k]));
  const rows = db
    .select({ id: vulnerabilities.id, cves: vulnerabilities.cves, kev: vulnerabilities.kev })
    .from(vulnerabilities)
    .all();
  for (const row of rows) {
    const matches = (row.cves ?? []).map((c) => kev.get(c)).filter((k) => k !== undefined);
    const isKev = matches.length > 0;
    if (!isKev && !row.kev) continue;
    const due = matches
      .map((m) => (m.dueDate ? new Date(m.dueDate) : null))
      .filter((d): d is Date => d !== null && !Number.isNaN(d.getTime()))
      .sort((a, b) => a.getTime() - b.getTime())[0];
    db.update(vulnerabilities)
      .set({ kev: isKev, kevDueAt: due ?? null, kevRansomware: matches.some((m) => m.ransomware) })
      .where(sql`${vulnerabilities.id} = ${row.id}`)
      .run();
  }
}

export const kev: Connector = {
  id: "kev",
  intervalMinutes: 720,
  hasDemo: false,
  isConfigured: () => getEnv().KEV_FEED === "on",
  async test() {
    const feed = await httpJson<KevFeed>(FEED, { label: LABEL, allowHosts: ["www.cisa.gov"] });
    return `Feed reachable: ${feed.count ?? feed.vulnerabilities?.length ?? 0} entries, catalogue ${feed.catalogVersion ?? "unknown"}.`;
  },
  async sync() {
    const feed = await httpJson<KevFeed>(FEED, { label: LABEL, allowHosts: ["www.cisa.gov"], timeoutMs: 60_000 });
    const entries = mapKev(feed);
    if (entries.length === 0) throw new Error("The KEV feed came back empty; keeping the previous copy.");
    const db = getDb();
    db.transaction((tx) => {
      tx.delete(kevEntries).run();
      for (let i = 0; i < entries.length; i += 400) {
        tx.insert(kevEntries).values(entries.slice(i, i + 400)).onConflictDoNothing().run();
      }
      recomputeKevFlags(tx);
    });
    return { entries: entries.length };
  },
  purge() {
    const db = getDb();
    db.delete(kevEntries).run();
    recomputeKevFlags(db);
  },
};
