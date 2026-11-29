import { severityFromWord, toSeverity } from "@/lib/severity";
import { guessAssetType, type AssetInput } from "../assets";

// Shapes follow the Tenable Vulnerability Management export API. Only the
// fields this app reads are typed; everything is optional because the export
// omits empty values.

export type TenableAsset = {
  id?: string;
  uuid?: string;
  hostname?: string | string[];
  fqdn?: string | string[];
  fqdns?: string[];
  netbios_name?: string | string[];
  netbios_names?: string[];
  ipv4?: string | string[];
  ipv4s?: string[];
  mac_address?: string | string[];
  mac_addresses?: string[];
  operating_system?: string | string[];
  operating_systems?: string[];
  device_type?: string;
  system_types?: string[];
  last_seen?: string;
};

export type TenableVuln = {
  asset?: TenableAsset;
  plugin?: {
    id?: number | string;
    name?: string;
    family?: string;
    synopsis?: string;
    solution?: string;
    cve?: string[];
    cvss3_base_score?: number;
    cvss_base_score?: number;
    vpr?: { score?: number };
    exploit_available?: boolean;
  };
  port?: { port?: number; protocol?: string };
  severity?: string;
  severity_id?: number;
  state?: string;
  first_found?: string;
  last_found?: string;
  last_fixed?: string;
};

const first = (v: string | string[] | undefined): string | undefined =>
  Array.isArray(v) ? v[0] : v;

export function mapTenableAsset(a: TenableAsset): AssetInput | null {
  const externalId = a.uuid ?? a.id;
  if (!externalId) return null;
  const fqdn = first(a.fqdn) ?? a.fqdns?.[0];
  const hostname = first(a.hostname) ?? first(a.netbios_name) ?? a.netbios_names?.[0] ?? fqdn;
  const ip = first(a.ipv4) ?? a.ipv4s?.[0];
  const os = first(a.operating_system) ?? a.operating_systems?.[0];
  const typeHint = [a.device_type, ...(a.system_types ?? []), os].filter(Boolean).join(" ");
  return {
    externalId,
    hostname: hostname ?? ip ?? null,
    fqdn: fqdn ?? null,
    ip: ip ?? null,
    mac: first(a.mac_address) ?? a.mac_addresses?.[0] ?? null,
    os: os ?? null,
    type: typeHint ? guessAssetType(typeHint) : undefined,
  };
}

export type MappedFinding = {
  asset: AssetInput;
  vulnerability: {
    pluginId: string;
    name: string;
    severity: number;
    cvss: number | null;
    vpr: number | null;
    cves: string[];
    family: string | null;
    synopsis: string | null;
    solution: string | null;
    exploitAvailable: boolean;
  };
  port: number;
  protocol: string;
  state: "open" | "reopened" | "fixed";
  firstSeen: Date;
  lastSeen: Date;
  fixedAt: Date | null;
};

const parseDate = (v: string | undefined): Date | null => {
  if (!v) return null;
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? null : d;
};

/** Returns null for rows the app cannot use (no asset, no plugin, or informational). */
export function mapTenableVuln(v: TenableVuln, now: Date): MappedFinding | null {
  const asset = v.asset ? mapTenableAsset(v.asset) : null;
  const pluginId = v.plugin?.id;
  if (!asset || pluginId == null) return null;

  const severity =
    typeof v.severity_id === "number" ? toSeverity(v.severity_id) : severityFromWord(v.severity);
  if (severity === 0) return null;

  const stateWord = (v.state ?? "OPEN").toUpperCase();
  const state = stateWord === "FIXED" ? "fixed" : stateWord === "REOPENED" ? "reopened" : "open";
  const firstSeen = parseDate(v.first_found) ?? now;

  return {
    asset,
    vulnerability: {
      pluginId: String(pluginId),
      name: v.plugin?.name ?? `Plugin ${pluginId}`,
      severity,
      cvss: v.plugin?.cvss3_base_score ?? v.plugin?.cvss_base_score ?? null,
      vpr: v.plugin?.vpr?.score ?? null,
      cves: (v.plugin?.cve ?? []).map((c) => c.toUpperCase()),
      family: v.plugin?.family ?? null,
      synopsis: v.plugin?.synopsis ?? null,
      solution: v.plugin?.solution ?? null,
      exploitAvailable: Boolean(v.plugin?.exploit_available),
    },
    port: v.port?.port ?? 0,
    protocol: (v.port?.protocol ?? "tcp").toLowerCase(),
    state,
    firstSeen,
    lastSeen: parseDate(v.last_found) ?? now,
    fixedAt: state === "fixed" ? (parseDate(v.last_fixed) ?? now) : null,
  };
}
