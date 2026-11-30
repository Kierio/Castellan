import "server-only";
import { getEnv } from "@/server/env";
import type { AssetInput } from "../assets";
import { httpJson } from "../http";
import { applyScan, purgeScanner, type ScannedFinding } from "../scanner";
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
  return applyScan(
    "tenable",
    {
      assets: payload.assets.map(mapTenableAsset).filter((a): a is AssetInput => a !== null),
      findings: payload.vulns.map((v) => mapTenableVuln(v, now)).filter((f): f is ScannedFinding => f !== null),
    },
    now,
  );
}

export const tenable: Connector = {
  id: "tenable",
  intervalMinutes: 360,
  hasDemo: true,
  isEnabled: () => getEnv().vulnScanner === "tenable",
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
    purgeScanner("tenable");
  },
};
