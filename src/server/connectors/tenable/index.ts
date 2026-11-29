import "server-only";
import { and, eq, inArray, lt, sql } from "drizzle-orm";
import { getDb } from "@/server/db/client";
import { exceptions, findings, remediations, vulnerabilities } from "@/server/db/schema";
import { getEnv } from "@/server/env";
import { clearAssetSource, createAssetUpserter, retireUnseenAssets } from "../assets";
import { httpJson } from "../http";
import { ConnectorError, type Connector, type SyncSummary } from "../types";
import { demoTenableAssets, demoTenableVulns } from "./demo";
import { mapTenableAsset, mapTenableVuln, type TenableAsset, type TenableVuln } from "./map";

const LABEL = "Tenable";
const ALLOW = ["cloud.tenable.com", ".cloud.tenable.com", ".tenable.com"];

function request<T>(path: string, init: { method?: "GET" | "POST"; body?: unknown } = {}) {
  const env = getEnv();
  return httpJson<T>(`${env.TENABLE_BASE_URL.replace(/\/$/, "")}${path}`, {
    label: LABEL,
    allowHosts: ALLOW,
    headers: {
      "X-ApiKeys": `accessKey=${env.TENABLE_ACCESS_KEY}; secretKey=${env.TENABLE_SECRET_KEY};`,
    },
    ...init,
  });
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Run one vulnerability export and download every chunk.
 * Without a time filter Tenable only returns the last 30 days, so each
 * export passes one explicitly.
 */
async function exportVulns(filters: Record<string, unknown>): Promise<TenableVuln[]> {
  const { export_uuid } = await request<{ export_uuid: string }>("/vulns/export", {
    method: "POST",
    body: { num_assets: 500, filters },
  });

  const deadline = Date.now() + 20 * 60_000;
  const downloaded = new Set<number>();
  const rows: TenableVuln[] = [];
  for (;;) {
    const status = await request<{ status: string; chunks_available?: number[] }>(
      `/vulns/export/${export_uuid}/status`,
    );
    for (const chunk of status.chunks_available ?? []) {
      if (downloaded.has(chunk)) continue;
      rows.push(...(await request<TenableVuln[]>(`/vulns/export/${export_uuid}/chunks/${chunk}`)));
      downloaded.add(chunk);
    }
    if (status.status === "FINISHED") return rows;
    if (status.status === "ERROR" || status.status === "CANCELLED") {
      throw new ConnectorError(`${LABEL}: the vulnerability export ${status.status.toLowerCase()}.`);
    }
    if (Date.now() > deadline) throw new ConnectorError(`${LABEL}: the export did not finish in 20 minutes.`);
    await sleep(5000);
  }
}

async function fetchLive(now: Date): Promise<{ assets: TenableAsset[]; vulns: TenableVuln[] }> {
  const severity = ["low", "medium", "high", "critical"];
  const { assets } = await request<{ assets: TenableAsset[] }>("/assets");
  // Everything currently open, however old …
  const open = await exportVulns({ state: ["OPEN", "REOPENED"], severity, first_found: 0 });
  // … plus what was fixed in the last 90 days, for remediation statistics.
  const fixedSince = Math.floor(now.getTime() / 1000) - 90 * 86_400;
  const fixed = await exportVulns({ state: ["FIXED"], severity, last_fixed: fixedSince });
  return { assets: assets ?? [], vulns: [...open, ...fixed] };
}

/** Write one sync's worth of Tenable data. Exported for tests. */
export function applyTenable(
  payload: { assets: TenableAsset[]; vulns: TenableVuln[] },
  now: Date,
): SyncSummary {
  const db = getDb();
  return db.transaction((tx) => {
    const upsertAsset = createAssetUpserter(tx, "tenable", now);
    let assetCount = 0;
    for (const raw of payload.assets) {
      const mapped = mapTenableAsset(raw);
      if (mapped && upsertAsset(mapped) != null) assetCount++;
    }

    const vulnIds = new Map(
      tx.select({ id: vulnerabilities.id, pluginId: vulnerabilities.pluginId }).from(vulnerabilities).all()
        .map((v) => [v.pluginId, v.id]),
    );
    const seenPlugins = new Set<string>();
    let open = 0;
    let fixed = 0;

    for (const raw of payload.vulns) {
      const m = mapTenableVuln(raw, now);
      if (!m) continue;
      const assetId = upsertAsset(m.asset);
      if (assetId == null) continue;

      let vulnerabilityId = vulnIds.get(m.vulnerability.pluginId);
      if (vulnerabilityId == null) {
        vulnerabilityId = tx.insert(vulnerabilities).values(m.vulnerability).returning({ id: vulnerabilities.id }).get().id;
        vulnIds.set(m.vulnerability.pluginId, vulnerabilityId);
      } else if (!seenPlugins.has(m.vulnerability.pluginId)) {
        tx.update(vulnerabilities).set(m.vulnerability).where(eq(vulnerabilities.id, vulnerabilityId)).run();
      }
      seenPlugins.add(m.vulnerability.pluginId);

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

    // Open findings missing from a full export no longer exist in Tenable
    // (asset deleted or aged out), so they are removed rather than left open.
    const stale = tx
      .delete(findings)
      .where(and(inArray(findings.state, ["open", "reopened"]), lt(findings.lastSeen, now)))
      .run().changes;

    retireUnseenAssets(tx, "tenable", now);
    return { assets: assetCount, open, fixed, removed: stale };
  });
}

export const tenable: Connector = {
  id: "tenable",
  intervalMinutes: 360,
  hasDemo: true,
  isConfigured() {
    const env = getEnv();
    return Boolean(env.TENABLE_ACCESS_KEY && env.TENABLE_SECRET_KEY);
  },
  async test() {
    const session = await request<{ username?: string; permissions?: number }>("/session");
    return `Connected as ${session.username ?? "API user"}.`;
  },
  async sync(mode, { now }) {
    const payload =
      mode === "live"
        ? await fetchLive(now)
        : { assets: demoTenableAssets(), vulns: demoTenableVulns(now) };
    return applyTenable(payload, now);
  },
  purge() {
    const db = getDb();
    db.transaction((tx) => {
      tx.delete(remediations).run();
      tx.delete(exceptions).run();
      tx.delete(findings).run();
      tx.delete(vulnerabilities).run();
      clearAssetSource(tx, "tenable");
    });
  },
};
