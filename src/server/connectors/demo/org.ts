// A fictional 100-person company used for demo data. Everything here is
// generated from a fixed seed, so the same "estate" appears on every sync.

export const DEMO_DOMAIN = "harbourline.example";
export const DEMO_TENANT = "harbourline";

/** Small deterministic PRNG (mulberry32). */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export function hashSeed(text: string): number {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

export type DemoGroup =
  | "laptop"
  | "desktop"
  | "winserver"
  | "linux"
  | "hypervisor"
  | "azure"
  | "firewall"
  | "switch"
  | "ap"
  | "router"
  | "printer"
  | "rogue";

export type DemoHost = {
  name: string;
  fqdn: string;
  ip: string;
  mac: string;
  os: string;
  group: DemoGroup;
  type: "workstation" | "server" | "network" | "printer" | "cloud" | "other";
  user?: string;
  inTenable: boolean;
  inDefender: boolean;
  inAuvik: boolean;
  inAzure: boolean;
};

export type DemoUser = {
  id: string;
  displayName: string;
  upn: string;
  department: string;
  mfa: boolean;
  role?: string;
};

const FIRST = [
  "Aisha", "Ben", "Carys", "Dev", "Elena", "Farid", "Grace", "Hamza", "Imogen", "Jonas",
  "Keira", "Liam", "Mei", "Nikhil", "Orla", "Pavel", "Quinn", "Rosa", "Sam", "Tariq",
  "Una", "Viktor", "Wren", "Xavier", "Yasmin", "Zofia",
];
const LAST = [
  "Adeyemi", "Bennett", "Clarke", "Dhillon", "Evans", "Fraser", "Gill", "Hughes", "Iqbal",
  "Jensen", "Khan", "Lindqvist", "Moreau", "Novak", "Okafor", "Patel", "Reid", "Santos",
  "Turner", "Whitfield",
];
const DEPARTMENTS = ["Finance", "Operations", "Sales", "Engineering", "People", "Marketing", "Support"];

const hex = (n: number) => n.toString(16).padStart(2, "0").toUpperCase();
const pad = (n: number, width = 3) => String(n).padStart(width, "0");

let usersCache: DemoUser[] | undefined;
let hostsCache: DemoHost[] | undefined;

export function demoUsers(): DemoUser[] {
  if (usersCache) return usersCache;
  const r = rng(1001);
  const seen = new Set<string>();
  const users: DemoUser[] = [];
  while (users.length < 100) {
    const first = FIRST[Math.floor(r() * FIRST.length)];
    const last = LAST[Math.floor(r() * LAST.length)];
    const upn = `${first}.${last}@${DEMO_DOMAIN}`.toLowerCase();
    if (seen.has(upn)) continue;
    seen.add(upn);
    const i = users.length;
    users.push({
      id: `00000000-0000-4000-8000-${pad(i, 12)}`,
      displayName: `${first} ${last}`,
      upn,
      department: DEPARTMENTS[Math.floor(r() * DEPARTMENTS.length)],
      // Nine people have not registered MFA, one of them an administrator.
      mfa: ![4, 17, 23, 38, 41, 56, 62, 77, 90].includes(i),
    });
  }
  const roles: [number, string][] = [
    [0, "Global Administrator"],
    [1, "Global Administrator"],
    [2, "Exchange Administrator"],
    [3, "Security Administrator"],
    [4, "User Administrator"],
    [5, "Helpdesk Administrator"],
    [6, "Intune Administrator"],
  ];
  for (const [index, role] of roles) users[index].role = role;
  usersCache = users;
  return users;
}

export function demoHosts(): DemoHost[] {
  if (hostsCache) return hostsCache;
  const r = rng(2002);
  const users = demoUsers();
  const hosts: DemoHost[] = [];
  let macCounter = 16;

  const add = (
    name: string,
    group: DemoGroup,
    ip: string,
    os: string,
    type: DemoHost["type"],
    coverage: Partial<Pick<DemoHost, "inTenable" | "inDefender" | "inAuvik" | "inAzure">>,
    user?: string,
  ) => {
    macCounter += 7;
    hosts.push({
      name,
      fqdn: group === "azure" ? `${name}.internal.cloudapp.net` : `${name.toLowerCase()}.${DEMO_DOMAIN}`,
      ip,
      mac: `00:1A:4B:${hex((macCounter >> 16) & 255)}:${hex((macCounter >> 8) & 255)}:${hex(macCounter & 255)}`,
      os,
      group,
      type,
      user,
      inTenable: false,
      inDefender: false,
      inAuvik: false,
      inAzure: false,
      ...coverage,
    });
  };

  // 75 laptops and 20 desktops. A few are missing from Tenable or Defender,
  // which is exactly what the coverage view is there to catch.
  for (let i = 1; i <= 75; i++) {
    add(`HL-LT-${pad(i)}`, "laptop", `10.20.${1 + Math.floor(i / 200)}.${10 + i}`,
      "Microsoft Windows 11 Enterprise", "workstation",
      { inTenable: ![7, 19, 33, 48, 61, 70].includes(i), inDefender: ![12, 33, 54, 66].includes(i), inAuvik: r() > 0.25 },
      users[i - 1]?.upn);
  }
  for (let i = 1; i <= 20; i++) {
    add(`HL-WS-${pad(i)}`, "desktop", `10.20.3.${10 + i}`,
      i <= 10 ? "Microsoft Windows 10 Enterprise" : "Microsoft Windows 11 Enterprise", "workstation",
      { inTenable: true, inDefender: i !== 9, inAuvik: true }, users[74 + i]?.upn);
  }

  const servers: [string, string, DemoGroup, boolean][] = [
    ["HL-DC01", "Microsoft Windows Server 2022 Standard", "winserver", true],
    ["HL-DC02", "Microsoft Windows Server 2022 Standard", "winserver", true],
    ["HL-FS01", "Microsoft Windows Server 2019 Standard", "winserver", true],
    ["HL-SQL01", "Microsoft Windows Server 2016 Standard", "winserver", true],
    ["HL-APP01", "Microsoft Windows Server 2019 Standard", "winserver", true],
    ["HL-RDS01", "Microsoft Windows Server 2019 Standard", "winserver", true],
    ["HL-PRINT01", "Microsoft Windows Server 2012 R2 Standard", "winserver", true],
    ["HL-WSUS01", "Microsoft Windows Server 2012 R2 Standard", "winserver", false],
    ["HL-APP02", "Ubuntu 22.04 LTS", "linux", false],
    ["HL-BKP01", "Ubuntu 20.04 LTS", "linux", false],
    ["HL-HV01", "VMware ESXi 8.0", "hypervisor", false],
    ["HL-HV02", "VMware ESXi 8.0", "hypervisor", false],
  ];
  servers.forEach(([name, os, group, defender], i) =>
    add(name, group, `10.20.10.${10 + i}`, os, "server", { inTenable: true, inDefender: defender, inAuvik: true }),
  );

  const azure: [string, string][] = [
    ["az-web-01", "Ubuntu 22.04 LTS"],
    ["az-web-02", "Ubuntu 22.04 LTS"],
    ["az-api-01", "Microsoft Windows Server 2022 Datacenter"],
    ["az-sql-01", "Microsoft Windows Server 2022 Datacenter"],
    ["az-fs-01", "Microsoft Windows Server 2022 Datacenter"],
    ["az-jump-01", "Microsoft Windows Server 2022 Datacenter"],
  ];
  azure.forEach(([name, os], i) =>
    add(name, "azure", `10.50.1.${4 + i}`, os, "cloud",
      { inTenable: i !== 1, inDefender: i !== 4, inAzure: true }),
  );

  add("HL-FW01", "firewall", "10.20.0.1", "Fortinet FortiOS 7.0.11", "network", { inTenable: true, inAuvik: true });
  add("HL-RTR01", "router", "10.20.0.2", "Cisco IOS-XE 17.6", "network", { inTenable: true, inAuvik: true });
  add("HL-CORE-SW01", "switch", "10.20.0.10", "Cisco IOS-XE 17.6", "network", { inTenable: true, inAuvik: true });
  for (let i = 1; i <= 4; i++) {
    add(`HL-SW-FL${i}`, "switch", `10.20.0.${10 + i}`, "Aruba AOS-CX 10.10", "network", { inTenable: true, inAuvik: true });
  }
  for (let i = 1; i <= 8; i++) {
    add(`HL-AP-${pad(i, 2)}`, "ap", `10.20.0.${30 + i}`, "Aruba Instant 8.10", "network", { inTenable: i <= 5, inAuvik: true });
  }
  for (let i = 1; i <= 4; i++) {
    add(`HL-PRN-${pad(i, 2)}`, "printer", `10.20.4.${10 + i}`, "HP LaserJet firmware", "printer", { inTenable: true, inAuvik: true });
  }

  // Devices only the network sees: nobody scans them and nothing protects them.
  const rogue: [string, string, DemoHost["type"]][] = [
    ["raspberrypi", "Linux", "other"],
    ["HL-NAS02", "Synology DSM 7.1", "server"],
    ["DESKTOP-7KQ2M1F", "Microsoft Windows 10 Home", "workstation"],
    ["HL-CCTV-NVR", "Embedded Linux", "other"],
    ["meeting-room-tv", "Android TV", "other"],
  ];
  rogue.forEach(([name, os, type], i) =>
    add(name, "rogue", `10.20.5.${40 + i}`, os, type, { inAuvik: true }),
  );

  hostsCache = hosts;
  return hosts;
}

/** ISO timestamp `days` (fractional allowed) before `now`. */
export function daysAgo(now: Date, days: number): string {
  return new Date(now.getTime() - days * 86_400_000).toISOString();
}

// ── Identity hygiene samples ───────────────────────────────────────────
// Used by the inactive-account, guest and app-credential checks. Offsets are
// in days so the same picture appears whenever the demo sync runs.

/**
 * Members who have stopped signing in, by index into demoUsers().
 * `daysInactive: null` means the account has never been used.
 */
export const DEMO_STALE_USERS: { index: number; daysInactive: number | null; createdDaysAgo: number }[] = [
  { index: 5, daysInactive: 132, createdDaysAgo: 900 }, // holds Helpdesk Administrator
  { index: 29, daysInactive: 97, createdDaysAgo: 640 },
  { index: 47, daysInactive: 214, createdDaysAgo: 1210 },
  { index: 68, daysInactive: 151, createdDaysAgo: 480 },
  { index: 83, daysInactive: null, createdDaysAgo: 64 },
];

/** A leaver whose account was disabled properly, so it must not be reported. */
export const DEMO_DISABLED_USER_INDEX = 91;

export type DemoGuest = {
  id: string;
  displayName: string;
  mail: string;
  upn: string;
  daysInactive: number | null;
  createdDaysAgo: number;
  state: "Accepted" | "PendingAcceptance";
};

export function demoGuests(): DemoGuest[] {
  const guest = (
    n: number,
    displayName: string,
    mail: string,
    daysInactive: number | null,
    createdDaysAgo: number,
    state: DemoGuest["state"] = "Accepted",
  ): DemoGuest => ({
    id: `00000000-0000-4000-9000-${pad(n, 12)}`,
    displayName,
    mail,
    upn: `${mail.replace("@", "_")}#EXT#@${DEMO_TENANT}.onmicrosoft.com`,
    daysInactive,
    createdDaysAgo,
    state,
  });
  return [
    guest(1, "Priya Nair (Northgate Audit)", "priya.nair@northgate-audit.example", 3, 210),
    guest(2, "Tom Hale (Kestrel IT Support)", "tom.hale@kestrel-it.example", 21, 540),
    guest(3, "Marta Lopes (Brightwater Design)", "marta.lopes@brightwater.example", 143, 400),
    guest(4, "Owen Price (Fenwick Legal)", "owen.price@fenwick-legal.example", null, 200, "PendingAcceptance"),
  ];
}

export type DemoAppCredential = {
  keyId: string;
  kind: "secret" | "certificate";
  name: string;
  /** First characters of a secret, as Graph reports them. Never the secret itself. */
  hint?: string;
  /** Days until expiry; negative when already expired. */
  expiresInDays: number;
};

export type DemoApp = { id: string; appId: string; displayName: string; credentials: DemoAppCredential[] };

export function demoApps(): DemoApp[] {
  const app = (n: number, appId: string, displayName: string, credentials: Omit<DemoAppCredential, "keyId">[]): DemoApp => ({
    id: `00000000-0000-4000-a000-${pad(n, 12)}`,
    appId,
    displayName,
    credentials: credentials.map((c, i) => ({ ...c, keyId: `00000000-0000-4000-b000-${pad(n * 10 + i, 12)}` })),
  });
  return [
    app(1, "8f2c1d3e-0000-4000-8000-000000000042", "HR Sync Service", [
      { kind: "secret", name: "hr-sync-2025", hint: "x7Q", expiresInDays: -12 },
      // Long gone: outside the one-year window, so it is not reported.
      { kind: "secret", name: "hr-sync-2023", hint: "pL2", expiresInDays: -520 },
    ]),
    app(2, "8f2c1d3e-0000-4000-8000-000000000043", "Intranet SSO", [
      { kind: "certificate", name: "CN=intranet-sso", expiresInDays: 6 },
    ]),
    app(3, "8f2c1d3e-0000-4000-8000-000000000044", "Backup Reporting", [
      { kind: "secret", name: "reporting-reader", hint: "Zk9", expiresInDays: 21 },
    ]),
    // Healthy: nothing due for most of a year.
    app(4, "8f2c1d3e-0000-4000-8000-000000000045", "Print Portal", [
      { kind: "secret", name: "print-portal", hint: "aB4", expiresInDays: 300 },
    ]),
  ];
}
