import "server-only";
import { like } from "drizzle-orm";
import { getDb } from "@/server/db/client";
import { metricSnapshots } from "@/server/db/schema";
import { getEnv } from "@/server/env";
import { severityFromWord } from "@/lib/severity";
import { purgeAlerts, upsertAlerts, type AlertInput } from "../alerts";
import { clearAssetSource, createAssetUpserter, retireUnseenAssets, type AssetInput, type AssetType } from "../assets";
import { daysAgo, demoHosts } from "../demo/org";
import { httpJson } from "../http";
import { recordMetric } from "../posture";
import type { Connector, SyncSummary } from "../types";

const LABEL = "Auvik";

// NOTE: these paths and attribute names follow Auvik's published v1 API
// (JSON:API). Confirm them against the API docs for your own tenant
// (https://auvikapi.<region>.my.auvik.com/docs) when first connecting.

export type AuvikDevice = {
  id?: string;
  attributes?: {
    deviceName?: string;
    deviceType?: string;
    ipAddresses?: string[];
    makeModel?: string;
    vendorName?: string;
    softwareVersion?: string;
    onlineStatus?: string;
  };
};

export type AuvikAlert = {
  id?: string;
  attributes?: {
    name?: string;
    description?: string;
    entityName?: string;
    entityType?: string;
    severity?: string;
    status?: string;
    detectedOn?: string;
    dismissed?: boolean;
  };
};

type Page<T> = { data?: T[]; links?: { next?: string } };

function base() {
  const region = (getEnv().AUVIK_REGION ?? "").toLowerCase();
  if (!/^[a-z]{2}\d{1,2}$/.test(region)) throw new Error("AUVIK_REGION should look like us1 or eu2.");
  return `https://auvikapi.${region}.my.auvik.com/v1`;
}

async function getAll<T>(path: string, max = 20_000): Promise<T[]> {
  const env = getEnv();
  const auth = Buffer.from(`${env.AUVIK_USERNAME}:${env.AUVIK_API_KEY}`).toString("base64");
  const items: T[] = [];
  let url: string | undefined = `${base()}${path}`;
  while (url && items.length < max) {
    const page: Page<T> = await httpJson<Page<T>>(url, {
      label: LABEL,
      allowHosts: [".my.auvik.com"],
      headers: { Authorization: `Basic ${auth}`, Accept: "application/vnd.api+json" },
    });
    items.push(...(page.data ?? []));
    url = page.links?.next || undefined;
  }
  return items;
}

const TYPE_MAP: Record<string, AssetType> = {
  firewall: "network",
  switch: "network",
  l3switch: "network",
  router: "network",
  accesspoint: "network",
  controller: "network",
  loadbalancer: "network",
  workstation: "workstation",
  server: "server",
  hypervisor: "server",
  storage: "server",
  printer: "printer",
  copier: "printer",
  phone: "mobile",
  tablet: "mobile",
};

export function mapAuvikDevice(d: AuvikDevice): AssetInput | null {
  const a = d.attributes;
  if (!d.id || !a) return null;
  const ip = a.ipAddresses?.[0] ?? null;
  if (!a.deviceName && !ip) return null;
  return {
    externalId: d.id,
    hostname: a.deviceName ?? ip,
    ip,
    os: [a.vendorName, a.makeModel, a.softwareVersion].filter(Boolean).join(" ") || null,
    type: TYPE_MAP[(a.deviceType ?? "").toLowerCase()] ?? "other",
  };
}

export function mapAuvikAlert(alert: AuvikAlert, now: Date): AlertInput | null {
  const a = alert.attributes;
  if (!alert.id || !a) return null;
  const when = new Date(a.detectedOn ?? "");
  const at = Number.isNaN(when.getTime()) ? now : when;
  const status = a.status ?? "created";
  return {
    externalId: alert.id,
    kind: "network",
    title: a.name ?? "Network alert",
    severity: severityFromWord(a.severity),
    category: a.entityType ?? "Network",
    entity: a.entityName ?? null,
    sourceStatus: status,
    detail: a.description ? { description: a.description.slice(0, 1000) } : null,
    firstSeen: at,
    lastUpdated: at,
    resolvedAtSource: status === "resolved" || a.dismissed === true,
  };
}

type Payload = { devices: AuvikDevice[]; alerts: AuvikAlert[] };

export function applyAuvik(payload: Payload, now: Date): SyncSummary {
  const db = getDb();
  return db.transaction((tx) => {
    const upsertAsset = createAssetUpserter(tx, "auvik", now);
    let devices = 0;
    for (const d of payload.devices) {
      const asset = mapAuvikDevice(d);
      if (asset && upsertAsset(asset) != null) devices++;
    }
    retireUnseenAssets(tx, "auvik", now);

    const alerts = payload.alerts
      .map((a) => mapAuvikAlert(a, now))
      .filter((a): a is AlertInput => a !== null);
    upsertAlerts(tx, "auvik", alerts, now);
    recordMetric(tx, "network.devices", devices, now);
    return { devices, alerts: alerts.length };
  });
}

function demoPayload(now: Date): Payload {
  const typeOf: Record<string, string> = {
    firewall: "firewall", switch: "switch", ap: "accessPoint", router: "router", printer: "printer",
    laptop: "workstation", desktop: "workstation", winserver: "server", linux: "server",
    hypervisor: "hypervisor", rogue: "unknown",
  };
  const devices: AuvikDevice[] = demoHosts()
    .filter((h) => h.inAuvik)
    .map((h) => ({
      id: `auvik-${h.name.toLowerCase()}`,
      attributes: {
        deviceName: h.name,
        deviceType: typeOf[h.group] ?? "unknown",
        ipAddresses: [h.ip],
        makeModel: h.os,
        onlineStatus: "online",
      },
    }));
  const alert = (
    n: number, name: string, severity: string, entityName: string, entityType: string,
    age: number, status = "created", description = "",
  ): AuvikAlert => ({
    id: `auvik-alert-${n}`,
    attributes: { name, severity, entityName, entityType, status, detectedOn: daysAgo(now, age), description },
  });
  return {
    devices,
    alerts: [
      alert(1, "Rogue DHCP server detected", "critical", "DESKTOP-7KQ2M1F", "device", 0.3, "created", "A device that is not an authorised DHCP server is answering DHCP requests on VLAN 20."),
      alert(2, "Device offline", "critical", "HL-AP-05", "device", 0.1, "created", "The access point has not responded for 15 minutes."),
      alert(3, "New device discovered", "warning", "raspberrypi", "device", 1.2, "created", "A device not seen before joined the network at 10.20.5.40."),
      alert(4, "High CPU utilization", "warning", "HL-CORE-SW01", "device", 0.5, "created", "CPU has been above 90% for 20 minutes."),
      alert(5, "Configuration change detected", "info", "HL-FW01", "device", 2.4, "created", "The running configuration changed outside a maintenance window."),
      alert(6, "Interface packet loss", "warning", "HL-SW-FL2", "interface", 3.1, "created", "Packet loss above 5% on uplink Gi1/0/48."),
      alert(7, "Storage utilization high", "warning", "HL-NAS02", "device", 4.0, "created", "Volume 1 is 92% full."),
      alert(8, "Internet connection lost", "emergency", "HL-FW01", "network", 6.2, "resolved", "The WAN1 interface lost connectivity for 14 minutes."),
      alert(9, "VPN tunnel down", "warning", "HL-FW01", "network", 8.5, "resolved", "Site-to-site tunnel to Azure dropped and re-established."),
      alert(10, "SNMP unreachable", "info", "HL-PRN-03", "device", 5.5, "created", "The device stopped responding to SNMP polls."),
      alert(11, "Temperature warning", "warning", "HL-SW-FL4", "device", 10, "resolved", "Chassis temperature exceeded the warning threshold."),
    ],
  };
}

export const auvik: Connector = {
  id: "auvik",
  intervalMinutes: 60,
  hasDemo: true,
  isConfigured() {
    const env = getEnv();
    return Boolean(env.AUVIK_REGION && env.AUVIK_USERNAME && env.AUVIK_API_KEY);
  },
  async test() {
    const tenants = await getAll<{ id?: string }>("/tenants", 100);
    return `Connected. ${tenants.length} Auvik site${tenants.length === 1 ? "" : "s"} visible.`;
  },
  async sync(mode, { now }) {
    if (mode === "demo") return applyAuvik(demoPayload(now), now);
    const since = new Date(now.getTime() - 30 * 86_400_000).toISOString();
    return applyAuvik(
      {
        devices: await getAll<AuvikDevice>("/inventory/device/info?page[first]=100"),
        alerts: await getAll<AuvikAlert>(
          `/alert/history/info?filter[detectedTimeAfter]=${encodeURIComponent(since)}&page[first]=100`,
          5000,
        ),
      },
      now,
    );
  },
  purge() {
    const db = getDb();
    db.transaction((tx) => {
      purgeAlerts(tx, "auvik");
      clearAssetSource(tx, "auvik");
      tx.delete(metricSnapshots).where(like(metricSnapshots.key, "network.%")).run();
    });
  },
};
