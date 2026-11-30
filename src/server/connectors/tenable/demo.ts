import { daysAgo, demoHosts, type DemoHost } from "../demo/org";
import { DEMO_SEV_WORD, demoFindings } from "../demo/vulns";
import type { TenableAsset, TenableVuln } from "./map";

const assetOf = (h: DemoHost): TenableAsset => ({
  uuid: `tnbl-${h.name.toLowerCase()}`,
  hostname: h.name,
  fqdn: h.fqdn,
  ipv4: h.ip,
  mac_address: h.mac,
  operating_system: [h.os],
  device_type: h.type === "network" ? "network" : h.type === "printer" ? "printer" : "general-purpose",
  last_seen: new Date().toISOString(),
});

/** Demo response for `GET /assets`. */
export function demoTenableAssets(): TenableAsset[] {
  return demoHosts().filter((h) => h.inTenable).map(assetOf);
}

/** Demo rows shaped like the vulnerability export chunks. */
export function demoTenableVulns(now: Date): TenableVuln[] {
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  return demoFindings((h) => h.inTenable).map(({ entry, host, ageDays, fixed, fixedDaysAgo }) => ({
    asset: assetOf(host),
    plugin: {
      id: entry.id,
      name: entry.name,
      family: entry.family,
      synopsis: entry.synopsis,
      solution: entry.solution,
      cve: entry.cves ?? [],
      cpe: entry.cpe ?? [],
      cvss3_base_score: entry.cvss,
      vpr: entry.vpr ? { score: entry.vpr } : undefined,
      exploit_available: Boolean(entry.exploit),
    },
    port: { port: entry.port ?? 0, protocol: entry.protocol ?? "tcp" },
    severity: DEMO_SEV_WORD[entry.sev],
    severity_id: entry.sev,
    state: fixed ? "FIXED" : "OPEN",
    first_found: daysAgo(today, ageDays),
    last_found: fixed ? daysAgo(today, fixedDaysAgo) : now.toISOString(),
    last_fixed: fixed ? daysAgo(today, fixedDaysAgo) : undefined,
  }));
}
