import "server-only";
import { and, eq, isNull, lt, sql } from "drizzle-orm";
import type { Db } from "@/server/db/client";
import { assets, type AssetRow } from "@/server/db/schema";

export type AssetSource = "tenable" | "qualys" | "defender" | "auvik" | "azure";
export type AssetType = AssetRow["type"];

export type AssetInput = {
  externalId: string;
  hostname?: string | null;
  fqdn?: string | null;
  ip?: string | null;
  mac?: string | null;
  os?: string | null;
  type?: AssetType;
};

const COLS = {
  tenable: { id: "tenableId", seen: "tenableSeenAt" },
  qualys: { id: "qualysId", seen: "qualysSeenAt" },
  defender: { id: "defenderId", seen: "defenderSeenAt" },
  auvik: { id: "auvikId", seen: "auvikSeenAt" },
  azure: { id: "azureId", seen: "azureSeenAt" },
} as const;

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

/**
 * Key used to recognise the same machine across tools: the lower-cased short
 * hostname, or the IP address when a source has no name for the device.
 */
export function assetKey(hostname?: string | null, ip?: string | null): string | null {
  const h = (hostname ?? "").trim().toLowerCase();
  if (h && !IPV4.test(h)) return h.split(".")[0];
  const address = (ip ?? "").trim() || (IPV4.test(h) ? h : "");
  return address || null;
}

export function guessAssetType(text: string): AssetType {
  const t = text.toLowerCase();
  if (/(firewall|switch|router|access ?point|wireless|fortios|ios-xe|junos|network)/.test(t)) return "network";
  if (/print/.test(t)) return "printer";
  if (/(windows server|server|linux|ubuntu|red hat|debian|esxi|hypervisor)/.test(t)) return "server";
  if (/(windows 1[01]|macos|mac os|workstation|laptop|desktop)/.test(t)) return "workstation";
  if (/(android|ios|iphone|ipad|phone|mobile)/.test(t)) return "mobile";
  return "other";
}

/**
 * Returns a function that merges one source's devices into the shared asset
 * table. Analyst-owned fields (criticality, owner, notes) are never touched.
 */
export function createAssetUpserter(db: Pick<Db, "select" | "insert" | "update">, source: AssetSource, now: Date) {
  const cols = COLS[source];
  const byKey = new Map(db.select().from(assets).all().map((a) => [a.key, a]));

  return function upsert(input: AssetInput): number | null {
    const key = assetKey(input.hostname, input.ip);
    if (!key) return null;
    const existing = byKey.get(key);
    const hostname = (input.hostname ?? "").trim() || input.ip || key;

    if (existing) {
      db.update(assets)
        .set({
          [cols.id]: input.externalId,
          [cols.seen]: now,
          fqdn: existing.fqdn ?? input.fqdn ?? null,
          ip: input.ip ?? existing.ip,
          mac: existing.mac ?? input.mac ?? null,
          // The scanner reports the fullest OS string, so it wins; other sources only fill a gap.
          os: source === "tenable" || source === "qualys" ? (input.os ?? existing.os) : (existing.os ?? input.os ?? null),
          type: existing.type === "other" && input.type ? input.type : existing.type,
        })
        .where(eq(assets.id, existing.id))
        .run();
      return existing.id;
    }

    const row = db
      .insert(assets)
      .values({
        key,
        hostname: IPV4.test(hostname) ? hostname : hostname.split(".")[0],
        fqdn: input.fqdn ?? null,
        ip: input.ip ?? null,
        mac: input.mac ?? null,
        os: input.os ?? null,
        type: input.type ?? "other",
        [cols.id]: input.externalId,
        [cols.seen]: now,
      })
      .returning()
      .get();
    byKey.set(key, row);
    return row.id;
  };
}

const allSourcesEmpty = and(
  isNull(assets.tenableId),
  isNull(assets.qualysId),
  isNull(assets.defenderId),
  isNull(assets.auvikId),
  isNull(assets.azureId),
);

/** After a sync: forget devices the source no longer reports, then drop orphans. */
export function retireUnseenAssets(db: Pick<Db, "update" | "delete">, source: AssetSource, syncStart: Date) {
  const cols = COLS[source];
  db.update(assets)
    .set({ [cols.id]: null, [cols.seen]: null })
    .where(lt(assets[cols.seen], syncStart))
    .run();
  db.delete(assets).where(allSourcesEmpty).run();
}

/** Remove every trace of one source from the asset table. */
export function clearAssetSource(db: Pick<Db, "update" | "delete">, source: AssetSource) {
  const cols = COLS[source];
  db.update(assets)
    .set({ [cols.id]: null, [cols.seen]: null })
    .where(sql`${assets[cols.id]} IS NOT NULL`)
    .run();
  db.delete(assets).where(allSourcesEmpty).run();
}
