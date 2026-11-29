import "server-only";
import { like } from "drizzle-orm";
import { isConnectorAppConfigured } from "@/server/auth/msal";
import { getDb } from "@/server/db/client";
import { metricSnapshots } from "@/server/db/schema";
import { purgeAlerts, upsertAlerts, type AlertInput } from "../alerts";
import { clearAssetSource, createAssetUpserter, retireUnseenAssets } from "../assets";
import { graphGet, graphGetAll, graphPost } from "../microsoft/graph";
import { purgePosture, recordMetric, recordReading, replacePostureItems } from "../posture";
import { ConnectorError, type Connector, type SyncSummary } from "../types";
import { demoHuntingDevices, demoIncidents, demoSecureScore } from "./demo";
import {
  mapHuntingDevice,
  mapIncident,
  mapSecureScoreActions,
  type GraphControlProfile,
  type GraphIncident,
  type GraphSecureScore,
  type HuntingDevice,
} from "./map";

const LABEL = "Defender XDR";

const DEVICE_QUERY = `DeviceInfo
| where Timestamp > ago(30d)
| summarize arg_max(Timestamp, *) by DeviceId
| where OnboardingStatus == "Onboarded"
| project DeviceId, DeviceName, OSPlatform, DeviceType, PublicIP`;

type Payload = {
  incidents: GraphIncident[];
  score?: GraphSecureScore;
  profiles: GraphControlProfile[];
  /** Null when the optional hunting permission has not been granted. */
  devices: HuntingDevice[] | null;
};

async function fetchLive(now: Date): Promise<Payload> {
  const since = new Date(now.getTime() - 30 * 86_400_000).toISOString();
  const incidents = await graphGetAll<GraphIncident>(
    LABEL,
    `/security/incidents?$filter=lastUpdateDateTime ge ${since}&$expand=alerts&$top=50`,
    2000,
  );
  const scores = await graphGet<{ value?: GraphSecureScore[] }>(LABEL, "/security/secureScores?$top=1");
  const profiles = await graphGetAll<GraphControlProfile>(LABEL, "/security/secureScoreControlProfiles?$top=200", 1000);

  // Device inventory needs ThreatHunting.Read.All. It only feeds the coverage
  // view, so a missing permission must not fail the whole sync.
  let devices: HuntingDevice[] | null = null;
  try {
    const result = await graphPost<{ results?: HuntingDevice[] }>(LABEL, "/security/runHuntingQuery", {
      Query: DEVICE_QUERY,
    });
    devices = result.results ?? [];
  } catch (error) {
    if (!(error instanceof ConnectorError && (error.status === 403 || error.status === 401))) throw error;
  }
  return { incidents, score: scores.value?.[0], profiles, devices };
}

export function applyDefender(payload: Payload, now: Date): SyncSummary {
  const db = getDb();
  return db.transaction((tx) => {
    const mapped = payload.incidents
      .map((i) => mapIncident(i, now))
      .filter((a): a is AlertInput => a !== null);
    upsertAlerts(tx, "defender", mapped, now);

    const actions = mapSecureScoreActions(payload.score, payload.profiles);
    replacePostureItems(tx, "defender", "secure_score_action", actions, now);

    const current = payload.score?.currentScore;
    const max = payload.score?.maxScore;
    if (current != null && max) {
      recordMetric(tx, "score.m365", (current / max) * 100, now);
      recordReading("score.m365", { current, max, at: now.getTime() });
    }

    let devices: number | string = "permission not granted";
    if (payload.devices) {
      const upsertAsset = createAssetUpserter(tx, "defender", now);
      devices = 0;
      for (const d of payload.devices) {
        const asset = mapHuntingDevice(d);
        if (asset && upsertAsset(asset) != null) devices++;
      }
      retireUnseenAssets(tx, "defender", now);
    }
    return { incidents: mapped.length, scoreActions: actions.length, devices };
  });
}

export const defender: Connector = {
  id: "defender",
  intervalMinutes: 15,
  hasDemo: true,
  isConfigured: isConnectorAppConfigured,
  async test() {
    const scores = await graphGet<{ value?: GraphSecureScore[] }>(LABEL, "/security/secureScores?$top=1");
    await graphGet(LABEL, "/security/incidents?$top=1");
    const s = scores.value?.[0];
    return s?.maxScore
      ? `Connected. Secure Score ${Math.round(((s.currentScore ?? 0) / s.maxScore) * 100)}%.`
      : "Connected.";
  },
  async sync(mode, { now }) {
    const payload: Payload =
      mode === "live"
        ? await fetchLive(now)
        : { incidents: demoIncidents(now), ...demoSecureScore(now), devices: demoHuntingDevices() };
    return applyDefender(payload, now);
  },
  purge() {
    const db = getDb();
    db.transaction((tx) => {
      purgeAlerts(tx, "defender");
      purgePosture(tx, "defender");
      clearAssetSource(tx, "defender");
      tx.delete(metricSnapshots).where(like(metricSnapshots.key, "score.m365%")).run();
    });
  },
};
