import { daysAgo, demoHosts, hashSeed, rng, type DemoGroup, type DemoHost } from "../demo/org";
import type { TenableAsset, TenableVuln } from "./map";

type Entry = {
  id: number;
  name: string;
  sev: 1 | 2 | 3 | 4;
  cvss: number;
  vpr?: number;
  cves?: string[];
  family: string;
  synopsis: string;
  solution: string;
  exploit?: boolean;
  port?: number;
  protocol?: string;
  /** Hosts by name, or groups with the share of that group affected. */
  hosts?: string[];
  groups?: Partial<Record<DemoGroup, number>>;
  /** Age range in days since first found. */
  age: [number, number];
  /** Share of affected hosts already fixed (shown as recently remediated). */
  fixed?: number;
};

const SEV_WORD = { 1: "low", 2: "medium", 3: "high", 4: "critical" } as const;
const SLA_DAYS = { 1: 90, 2: 30, 3: 14, 4: 7 } as const;

// Plugin IDs are illustrative. CVE IDs are real so the KEV feed matches them.
const CATALOG: Entry[] = [
  { id: 900101, name: "Apache Log4j < 2.15.0 Remote Code Execution (Log4Shell)", sev: 4, cvss: 10, vpr: 10, cves: ["CVE-2021-44228"], family: "Misc.", synopsis: "A logging library on the remote host allows unauthenticated remote code execution.", solution: "Upgrade Apache Log4j to 2.17.1 or later, or remove the JndiLookup class.", exploit: true, port: 8443, hosts: ["HL-APP01", "az-api-01"], age: [120, 260] },
  { id: 900102, name: "Microsoft Windows Server 2012 R2 SEoL", sev: 4, cvss: 10, family: "Windows", synopsis: "The remote operating system is no longer supported by its vendor.", solution: "Upgrade to a supported version of Windows Server.", hosts: ["HL-PRINT01", "HL-WSUS01"], age: [300, 420] },
  { id: 900103, name: "Microsoft SQL Server Unsupported Version Detection", sev: 4, cvss: 10, family: "Databases", synopsis: "An unsupported version of a database server is running on the remote host.", solution: "Upgrade to a version of Microsoft SQL Server that is currently supported.", port: 1433, hosts: ["HL-SQL01"], age: [200, 380] },
  { id: 900104, name: "Fortinet FortiOS SSL-VPN Heap Buffer Overflow (FG-IR-23-097)", sev: 4, cvss: 9.8, vpr: 9.6, cves: ["CVE-2023-27997"], family: "Firewalls", synopsis: "The remote firewall is affected by a pre-authentication remote code execution vulnerability.", solution: "Upgrade FortiOS to 7.0.12, 7.2.5 or later.", exploit: true, port: 10443, hosts: ["HL-FW01"], age: [45, 90] },
  { id: 900105, name: "Fortinet FortiOS Out-of-Bounds Write in sslvpnd (FG-IR-24-015)", sev: 4, cvss: 9.8, vpr: 9.4, cves: ["CVE-2024-21762"], family: "Firewalls", synopsis: "The remote firewall is affected by a remote code execution vulnerability in the SSL-VPN daemon.", solution: "Upgrade FortiOS to 7.0.14, 7.2.7 or later, or disable SSL-VPN.", exploit: true, port: 10443, hosts: ["HL-FW01"], age: [45, 90] },
  { id: 900106, name: "Microsoft Outlook Elevation of Privilege (March 2023)", sev: 4, cvss: 9.8, vpr: 9.2, cves: ["CVE-2023-23397"], family: "Windows : Microsoft Bulletins", synopsis: "The Microsoft Outlook install on the remote host is missing a security update.", solution: "Apply the Microsoft Office security updates for March 2023 or later.", exploit: true, groups: { laptop: 0.07 }, age: [20, 70] },
  { id: 900107, name: "Microsoft Message Queuing Remote Code Execution (April 2023)", sev: 4, cvss: 9.8, vpr: 7.4, cves: ["CVE-2023-21554"], family: "Windows", synopsis: "The remote Windows host is affected by a remote code execution vulnerability in MSMQ.", solution: "Apply the April 2023 cumulative update, or disable the Message Queuing feature.", port: 1801, hosts: ["HL-APP01", "HL-FS01"], age: [30, 60] },
  { id: 900108, name: "Microsoft Windows 10 SEoL", sev: 4, cvss: 10, family: "Windows", synopsis: "The remote operating system is no longer supported by its vendor.", solution: "Upgrade to Windows 11 or enrol the device in Extended Security Updates.", groups: { desktop: 0.5 }, age: [3, 14] },
  { id: 900109, name: "Oracle Java SE Unsupported Version Detection", sev: 4, cvss: 10, family: "Misc.", synopsis: "The remote host has an unsupported version of a Java runtime installed.", solution: "Upgrade to a supported Java release or remove it.", hosts: ["HL-APP02", "HL-WS-004", "HL-WS-015"], age: [90, 200] },
  { id: 900110, name: "Mozilla Firefox < 131.0.2 Use After Free", sev: 4, cvss: 9.8, vpr: 8.9, cves: ["CVE-2024-9680"], family: "Windows", synopsis: "A web browser installed on the remote host is affected by a use-after-free vulnerability.", solution: "Upgrade Mozilla Firefox to 131.0.2 or later.", exploit: true, groups: { laptop: 0.05 }, age: [15, 50] },
  { id: 900201, name: "OpenSSH < 9.8 Signal Handler Race Condition (regreSSHion)", sev: 3, cvss: 8.1, vpr: 6.7, cves: ["CVE-2024-6387"], family: "Misc.", synopsis: "The SSH server on the remote host is affected by a remote code execution vulnerability.", solution: "Upgrade OpenSSH to 9.8p1 or later, or apply the vendor's backported fix.", port: 22, hosts: ["HL-APP02", "HL-BKP01", "az-web-01"], age: [25, 80] },
  { id: 900202, name: "Google Chrome < 124.0.6367.201 Use After Free", sev: 3, cvss: 8.8, vpr: 7.4, cves: ["CVE-2024-4671"], family: "Windows", synopsis: "A web browser installed on the remote host is affected by a use-after-free vulnerability.", solution: "Upgrade Google Chrome to 124.0.6367.201 or later.", exploit: true, groups: { laptop: 0.14, desktop: 0.2 }, age: [10, 40], fixed: 0.5 },
  { id: 900203, name: "RARLAB WinRAR < 6.23 Code Execution", sev: 3, cvss: 7.8, vpr: 8.4, cves: ["CVE-2023-38831"], family: "Windows", synopsis: "An archive utility on the remote host allows code execution when a crafted archive is opened.", solution: "Upgrade WinRAR to 6.23 or later.", exploit: true, groups: { laptop: 0.1 }, age: [40, 150] },
  { id: 900204, name: "7-Zip < 24.09 Mark-of-the-Web Bypass", sev: 3, cvss: 7.0, vpr: 6.9, cves: ["CVE-2025-0411"], family: "Windows", synopsis: "An archive utility on the remote host can be used to bypass Mark-of-the-Web protections.", solution: "Upgrade 7-Zip to 24.09 or later.", exploit: true, groups: { laptop: 0.2, desktop: 0.25 }, age: [20, 120] },
  { id: 900205, name: "Adobe Acrobat Reader Out-of-Bounds Write (APSB23-34)", sev: 3, cvss: 7.8, vpr: 7.4, cves: ["CVE-2023-26369"], family: "Windows", synopsis: "The PDF reader installed on the remote host is affected by an out-of-bounds write.", solution: "Apply the update described in Adobe security bulletin APSB23-34.", exploit: true, groups: { laptop: 0.06 }, age: [60, 180] },
  { id: 900206, name: "Windows Common Log File System Driver Elevation of Privilege (April 2023)", sev: 3, cvss: 7.8, vpr: 9.0, cves: ["CVE-2023-28252"], family: "Windows : Microsoft Bulletins", synopsis: "The remote Windows host is missing a security update.", solution: "Apply the April 2023 cumulative update or later.", exploit: true, groups: { desktop: 0.15, winserver: 0.25 }, age: [20, 60] },
  { id: 900207, name: "Windows Print Spooler Remote Code Execution (PrintNightmare)", sev: 3, cvss: 8.8, vpr: 9.6, cves: ["CVE-2021-34527"], family: "Windows", synopsis: "The remote Windows host is affected by a remote code execution vulnerability in the print spooler.", solution: "Apply the July 2021 out-of-band update and review Point and Print settings.", exploit: true, hosts: ["HL-PRINT01"], age: [300, 400] },
  { id: 900208, name: "Security Updates for Microsoft Office Products (July 2024)", sev: 3, cvss: 8.8, vpr: 6.7, cves: ["CVE-2024-38021"], family: "Windows : Microsoft Bulletins", synopsis: "The Microsoft Office products on the remote host are missing security updates.", solution: "Apply the latest Microsoft Office updates.", groups: { laptop: 0.12, desktop: 0.1 }, age: [15, 55], fixed: 0.4 },
  { id: 900209, name: "Security Updates for Windows 11 (November 2026)", sev: 3, cvss: 8.8, family: "Windows : Microsoft Bulletins", synopsis: "The remote Windows host is missing this month's cumulative update.", solution: "Install the November 2026 cumulative update.", groups: { laptop: 0.34, desktop: 0.2 }, age: [3, 17], fixed: 0.6 },
  { id: 900210, name: "Security Updates for Windows Server (November 2026)", sev: 3, cvss: 8.8, family: "Windows : Microsoft Bulletins", synopsis: "The remote Windows Server host is missing this month's cumulative update.", solution: "Install the November 2026 cumulative update in the next maintenance window.", groups: { winserver: 0.5, azure: 0.5 }, age: [3, 17] },
  { id: 900211, name: "Microsoft Edge (Chromium) Multiple Vulnerabilities", sev: 3, cvss: 8.8, family: "Windows", synopsis: "The web browser on the remote host is missing security updates.", solution: "Allow Microsoft Edge to update to the current stable release.", groups: { laptop: 0.16, desktop: 0.3 }, age: [4, 25], fixed: 0.5 },
  { id: 900212, name: "SSL Medium Strength Cipher Suites Supported (SWEET32)", sev: 3, cvss: 7.5, vpr: 5.1, cves: ["CVE-2016-2183"], family: "General", synopsis: "The remote service supports medium-strength SSL ciphers.", solution: "Reconfigure the service to disable 3DES cipher suites.", port: 443, groups: { printer: 1 }, hosts: ["HL-SQL01", "HL-RDS01"], age: [150, 400] },
  { id: 900213, name: "SNMP Agent Default Community Name (public)", sev: 3, cvss: 7.5, vpr: 5.2, cves: ["CVE-1999-0517"], family: "SNMP", synopsis: "The community name of the remote SNMP server can be guessed.", solution: "Disable SNMP v1/v2c or change the default community string.", port: 161, protocol: "udp", groups: { printer: 0.75, switch: 0.4 }, age: [150, 400] },
  { id: 900301, name: "VMware ESXi Active Directory Authentication Bypass (VMSA-2024-0013)", sev: 2, cvss: 6.8, vpr: 8.4, cves: ["CVE-2024-37085"], family: "Misc.", synopsis: "The remote hypervisor is affected by an authentication bypass vulnerability.", solution: "Upgrade ESXi to 8.0 U3 or later.", exploit: true, groups: { hypervisor: 1 }, age: [50, 110] },
  { id: 900302, name: "Zoom Client for Meetings Multiple Vulnerabilities", sev: 2, cvss: 6.5, family: "Windows", synopsis: "The video conferencing client on the remote host is missing security updates.", solution: "Upgrade the Zoom client to the latest release.", groups: { laptop: 0.25 }, age: [10, 90], fixed: 0.3 },
  { id: 900303, name: "SSL Certificate Cannot Be Trusted", sev: 2, cvss: 6.5, family: "General", synopsis: "The SSL certificate for this service cannot be trusted.", solution: "Install a certificate issued by the internal CA or a public CA.", port: 443, groups: { winserver: 0.4, switch: 0.6, ap: 0.6, printer: 1, firewall: 1, hypervisor: 1 }, age: [200, 420] },
  { id: 900304, name: "SSL Self-Signed Certificate", sev: 2, cvss: 6.5, family: "General", synopsis: "The SSL certificate chain for this service ends in an unrecognised self-signed certificate.", solution: "Install a certificate issued by the internal CA or a public CA.", port: 443, groups: { switch: 0.6, ap: 0.4, printer: 1, hypervisor: 1 }, age: [200, 420] },
  { id: 900305, name: "TLS Version 1.0 Protocol Detection", sev: 2, cvss: 6.5, family: "Service detection", synopsis: "The remote service encrypts traffic using an older version of TLS.", solution: "Enable TLS 1.2 or 1.3 and disable TLS 1.0.", port: 443, groups: { printer: 1, switch: 0.4 }, hosts: ["HL-PRINT01", "HL-WSUS01"], age: [200, 420] },
  { id: 900306, name: "SMB Signing not required", sev: 2, cvss: 5.3, family: "Misc.", synopsis: "Signing is not required on the remote SMB server.", solution: "Enforce message signing in the host's configuration or by Group Policy.", port: 445, groups: { desktop: 0.4, winserver: 0.25, laptop: 0.08 }, age: [100, 400] },
  { id: 900307, name: "Terminal Services Doesn't Use Network Level Authentication (NLA) Only", sev: 2, cvss: 4.0, family: "Misc.", synopsis: "The remote Terminal Services does not use Network Level Authentication only.", solution: "Require Network Level Authentication for Remote Desktop connections.", port: 3389, hosts: ["HL-RDS01", "az-jump-01"], age: [100, 300] },
  { id: 900308, name: "HP LaserJet Printers Firmware Multiple Vulnerabilities", sev: 2, cvss: 6.1, family: "Misc.", synopsis: "The remote printer firmware is missing security fixes.", solution: "Update the printer firmware to the latest version.", groups: { printer: 1 }, age: [120, 300] },
  { id: 900401, name: "VMware Tools Authentication Bypass (VMSA-2023-0013)", sev: 1, cvss: 3.9, vpr: 6.6, cves: ["CVE-2023-20867"], family: "Windows", synopsis: "The virtualisation tools on the remote host are affected by an authentication bypass.", solution: "Upgrade VMware Tools to 12.2.5 or later.", exploit: true, groups: { winserver: 0.4 }, age: [60, 200] },
  { id: 900402, name: "SSH Weak Key Exchange Algorithms Enabled", sev: 1, cvss: 3.7, family: "Misc.", synopsis: "The remote SSH server allows weak key exchange algorithms.", solution: "Disable the weak key exchange algorithms.", port: 22, groups: { linux: 1, switch: 0.8, router: 1, hypervisor: 1 }, age: [200, 420] },
  { id: 900403, name: "SSH Server CBC Mode Ciphers Enabled", sev: 1, cvss: 3.7, family: "Misc.", synopsis: "The SSH server is configured to use Cipher Block Chaining.", solution: "Disable CBC mode ciphers and enable CTR or GCM modes.", port: 22, groups: { switch: 0.8, router: 1 }, age: [200, 420] },
  { id: 900404, name: "ICMP Timestamp Request Remote Date Disclosure", sev: 1, cvss: 2.1, cves: ["CVE-1999-0524"], family: "General", synopsis: "It is possible to determine the exact time set on the remote host.", solution: "Filter ICMP timestamp requests and replies.", protocol: "icmp", groups: { switch: 1, ap: 0.6, printer: 1, winserver: 0.5, linux: 1, router: 1, firewall: 1 }, age: [200, 420] },
];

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
  const hosts = demoHosts().filter((h) => h.inTenable);
  const rows: TenableVuln[] = [];

  for (const entry of CATALOG) {
    for (const host of hosts) {
      const r = rng(hashSeed(`${entry.id}:${host.name}`));
      const named = entry.hosts?.includes(host.name) ?? false;
      const share = entry.groups?.[host.group] ?? 0;
      if (!named && r() >= share) continue;

      // Long-standing issues keep their catalogue age. Everything else is
      // spread around its SLA window so the demo shows a realistic mix of
      // on-track, due-soon and overdue findings.
      const window = entry.exploit ? 7 : SLA_DAYS[entry.sev];
      const [lo, hi] = entry.age[0] >= 250 ? entry.age : [0.5, window * 1.8];
      const age = lo + r() * (hi - lo);
      const isFixed = !named && r() < (entry.fixed ?? 0);
      const fixedDaysAgo = Math.max(0.1, Math.min(age - 0.2, 1 + r() * 40));
      rows.push({
        asset: assetOf(host),
        plugin: {
          id: entry.id,
          name: entry.name,
          family: entry.family,
          synopsis: entry.synopsis,
          solution: entry.solution,
          cve: entry.cves ?? [],
          cvss3_base_score: entry.cvss,
          vpr: entry.vpr ? { score: entry.vpr } : undefined,
          exploit_available: Boolean(entry.exploit),
        },
        port: { port: entry.port ?? 0, protocol: entry.protocol ?? "tcp" },
        severity: SEV_WORD[entry.sev],
        severity_id: entry.sev,
        state: isFixed ? "FIXED" : "OPEN",
        first_found: daysAgo(today, age),
        last_found: isFixed ? daysAgo(today, fixedDaysAgo) : now.toISOString(),
        last_fixed: isFixed ? daysAgo(today, fixedDaysAgo) : undefined,
      });
    }
  }
  return rows;
}
