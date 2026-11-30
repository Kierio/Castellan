import { describe, expect, it } from "vitest";
import { assetKey, guessAssetType } from "@/server/connectors/assets";
import { mapAuvikAlert, mapAuvikDevice } from "@/server/connectors/auvik";
import { groupAssessments } from "@/server/connectors/azure";
import { demoIncidents, demoSecureScore } from "@/server/connectors/defender/demo";
import { mapHuntingDevice, mapIncident, mapSecureScoreActions } from "@/server/connectors/defender/map";
import { mapMfaGaps, mapPrivilegedRoles } from "@/server/connectors/entra";
import { assertSafeUrl, hostAllowed } from "@/server/connectors/http";
import { localStatusFor, toAdf } from "@/server/connectors/jira";
import { mapKev } from "@/server/connectors/kev";
import { buildCard } from "@/server/connectors/teams";
import { demoTenableVulns } from "@/server/connectors/tenable/demo";
import { mapTenableAsset, mapTenableVuln } from "@/server/connectors/tenable/map";
import { redact } from "@/server/sync/runner";

const NOW = new Date("2026-11-29T10:00:00Z");

describe("asset matching", () => {
  it("matches the same machine across tools by short hostname", () => {
    expect(assetKey("HL-LT-014")).toBe("hl-lt-014");
    expect(assetKey("hl-lt-014.corp.example")).toBe("hl-lt-014");
    expect(assetKey("HL-LT-014.CORP.EXAMPLE", "10.0.0.5")).toBe("hl-lt-014");
  });
  it("falls back to the IP address when there is no name", () => {
    expect(assetKey(null, "10.20.5.40")).toBe("10.20.5.40");
    expect(assetKey("10.20.5.40")).toBe("10.20.5.40");
    expect(assetKey("", "")).toBeNull();
  });
  it("guesses a device type from OS and role text", () => {
    expect(guessAssetType("Microsoft Windows 11 Enterprise")).toBe("workstation");
    expect(guessAssetType("Microsoft Windows Server 2022 Standard")).toBe("server");
    expect(guessAssetType("network Fortinet FortiOS 7.0.11")).toBe("network");
    expect(guessAssetType("printer HP LaserJet")).toBe("printer");
    expect(guessAssetType("something else")).toBe("other");
  });
});

describe("Tenable mapping", () => {
  const row = {
    asset: { uuid: "a-1", hostname: "HL-APP01", fqdn: "hl-app01.corp.example", ipv4: "10.20.10.14", operating_system: ["Microsoft Windows Server 2019 Standard"] },
    plugin: { id: 156327, name: "Apache Log4j RCE", cve: ["cve-2021-44228"], cvss3_base_score: 10, vpr: { score: 10 }, exploit_available: true, solution: "Upgrade." },
    port: { port: 8443, protocol: "TCP" },
    severity: "critical",
    severity_id: 4,
    state: "REOPENED",
    first_found: "2026-08-01T00:00:00Z",
    last_found: "2026-11-28T00:00:00Z",
  };

  it("maps an export row", () => {
    const m = mapTenableVuln(row, NOW)!;
    expect(m.asset).toMatchObject({ externalId: "a-1", hostname: "HL-APP01", ip: "10.20.10.14", type: "server" });
    expect(m.vulnerability).toMatchObject({ externalId: "156327", severity: 4, cvss: 10, vendorScore: 10, cves: ["CVE-2021-44228"], exploitAvailable: true, product: null });
    expect(m).toMatchObject({ port: 8443, protocol: "tcp", state: "reopened", fixedAt: null });
    expect(m.firstSeen.toISOString()).toBe("2026-08-01T00:00:00.000Z");
  });

  it("records when a finding was fixed", () => {
    const m = mapTenableVuln({ ...row, state: "FIXED", last_fixed: "2026-11-20T00:00:00Z" }, NOW)!;
    expect(m.state).toBe("fixed");
    expect(m.fixedAt?.toISOString()).toBe("2026-11-20T00:00:00.000Z");
  });

  it("drops informational rows and rows it cannot place", () => {
    expect(mapTenableVuln({ ...row, severity_id: 0 }, NOW)).toBeNull();
    expect(mapTenableVuln({ ...row, asset: undefined }, NOW)).toBeNull();
    expect(mapTenableVuln({ ...row, plugin: {} }, NOW)).toBeNull();
  });

  it("tolerates array-valued and missing asset fields", () => {
    expect(mapTenableAsset({ id: "x", netbios_name: ["PC1"], ipv4: ["10.0.0.1", "10.0.0.2"] })).toMatchObject({
      externalId: "x",
      hostname: "PC1",
      ip: "10.0.0.1",
    });
    expect(mapTenableAsset({ hostname: "no-id" })).toBeNull();
  });

  it("the demo generator is deterministic and every row maps", () => {
    const a = demoTenableVulns(NOW);
    const b = demoTenableVulns(NOW);
    expect(a.length).toBeGreaterThan(150);
    expect(a.map((r) => `${r.plugin?.id}:${r.asset?.hostname}:${r.state}`)).toEqual(
      b.map((r) => `${r.plugin?.id}:${r.asset?.hostname}:${r.state}`),
    );
    expect(a.every((r) => mapTenableVuln(r, NOW) !== null)).toBe(true);
  });
});

describe("Defender mapping", () => {
  it("maps an incident, taking the device as the entity", () => {
    const incident = demoIncidents(NOW)[0];
    const m = mapIncident(incident, NOW)!;
    expect(m).toMatchObject({ kind: "incident", severity: 3, entity: "hl-fs01", sourceStatus: "active", resolvedAtSource: false });
    expect(m.detail?.alertCount).toBe(4);
  });
  it("marks incidents resolved in Defender", () => {
    const resolved = demoIncidents(NOW).find((i) => i.status === "resolved")!;
    expect(mapIncident(resolved, NOW)?.resolvedAtSource).toBe(true);
    expect(mapIncident({}, NOW)).toBeNull();
  });
  it("lists only Secure Score actions with points left to gain, biggest first", () => {
    const { score, profiles } = demoSecureScore(NOW);
    const actions = mapSecureScoreActions(score, profiles);
    expect(actions.length).toBeGreaterThan(5);
    expect(actions.some((a) => a.externalId === "OneAdmin")).toBe(false); // already at full marks
    const points = actions.map((a) => a.detail?.points as number);
    expect([...points].sort((x, y) => y - x)).toEqual(points);
  });
  it("maps hunting rows to assets", () => {
    expect(mapHuntingDevice({ DeviceId: "d1", DeviceName: "hl-lt-001.corp.example", OSPlatform: "Windows11", DeviceType: "Workstation" }))
      .toMatchObject({ externalId: "d1", hostname: "hl-lt-001.corp.example", type: "workstation" });
    expect(mapHuntingDevice({ DeviceId: "d1" })).toBeNull();
  });
});

describe("Entra mapping", () => {
  it("flags members without MFA, admins as critical, and ignores guests", () => {
    const gaps = mapMfaGaps([
      { id: "1", userDisplayName: "A", userType: "member", isMfaRegistered: false, isAdmin: true },
      { id: "2", userDisplayName: "B", userType: "member", isMfaRegistered: false },
      { id: "3", userDisplayName: "C", userType: "member", isMfaRegistered: true },
      { id: "4", userDisplayName: "D", userType: "guest", isMfaRegistered: false },
    ]);
    expect(gaps.map((g) => [g.externalId, g.severity])).toEqual([["1", 4], ["2", 2]]);
  });
  it("names the role and ranks Global Administrator highest", () => {
    const roles = mapPrivilegedRoles(
      [
        { id: "a", roleDefinitionId: "r1", principal: { "@odata.type": "#microsoft.graph.user", displayName: "Alice" } },
        { id: "b", roleDefinitionId: "r2", principal: { "@odata.type": "#microsoft.graph.servicePrincipal", displayName: "Sync app" } },
      ],
      [{ id: "r1", displayName: "Global Administrator" }, { id: "r2", displayName: "Reports Reader" }],
    );
    expect(roles[0]).toMatchObject({ severity: 3, detail: { role: "Global Administrator", principalType: "user" } });
    expect(roles[1]).toMatchObject({ severity: 1, detail: { role: "Reports Reader", principalType: "servicePrincipal" } });
  });
});

describe("Azure, Auvik, KEV, Jira, Teams", () => {
  it("groups Defender for Cloud assessments into one recommendation each", () => {
    const grouped = groupAssessments([
      { key: "k1", title: "Enable JIT", sev: "High", rid: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm1", link: "portal.azure.com/x" },
      { key: "k1", title: "Enable JIT", sev: "High", rid: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm2" },
      { key: "k2", title: "Purge protection", sev: "Medium", rid: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv" },
    ]);
    expect(grouped).toHaveLength(2);
    expect(grouped[0]).toMatchObject({ externalId: "k1", severity: 3, resource: "2 resources", url: "https://portal.azure.com/x" });
    expect(grouped[1]).toMatchObject({ severity: 2, resource: "kv" });
  });

  it("maps Auvik devices and alerts", () => {
    expect(mapAuvikDevice({ id: "d", attributes: { deviceName: "HL-FW01", deviceType: "firewall", ipAddresses: ["10.20.0.1"] } }))
      .toMatchObject({ externalId: "d", hostname: "HL-FW01", ip: "10.20.0.1", type: "network" });
    expect(mapAuvikDevice({ id: "d", attributes: {} })).toBeNull();
    expect(mapAuvikAlert({ id: "a", attributes: { name: "Device offline", severity: "emergency", status: "resolved", detectedOn: "2026-11-28T08:00:00Z" } }, NOW))
      .toMatchObject({ severity: 4, resolvedAtSource: true, kind: "network" });
  });

  it("parses the KEV feed", () => {
    const entries = mapKev({
      vulnerabilities: [
        { cveID: "cve-2021-44228", vendorProject: "Apache", knownRansomwareCampaignUse: "Known", dueDate: "2021-12-24" },
        { vendorProject: "No CVE" },
      ],
    });
    expect(entries).toEqual([
      expect.objectContaining({ cve: "CVE-2021-44228", ransomware: true, dueDate: "2021-12-24" }),
    ]);
  });

  it("builds Jira documents and maps status categories", () => {
    expect(toAdf("one\n\ntwo").content).toHaveLength(3);
    expect(toAdf("one\n\ntwo").content[1].content).toEqual([]);
    expect(localStatusFor("done")).toBe("done");
    expect(localStatusFor("indeterminate")).toBe("in_progress");
    expect(localStatusFor("new")).toBe("open");
  });

  it("builds a Teams Adaptive Card with a link back to the app", () => {
    const card = buildCard({ kind: "alert", title: "T", text: "Body", facts: [["Severity", "High"]], path: "/alerts/7" }, "https://secanalyst.corp.example/");
    const content = card.attachments[0].content;
    expect(card.type).toBe("message");
    expect(card.attachments[0].contentType).toBe("application/vnd.microsoft.card.adaptive");
    expect(content.actions[0]).toMatchObject({ type: "Action.OpenUrl", url: "https://secanalyst.corp.example/alerts/7" });
    expect(content.body).toHaveLength(3);
  });
});

describe("outbound request safety", () => {
  it("only allows the hosts a connector is meant to reach", () => {
    expect(hostAllowed("cloud.tenable.com", ["cloud.tenable.com"])).toBe(true);
    expect(hostAllowed("acme.atlassian.net", [".atlassian.net"])).toBe(true);
    expect(hostAllowed("atlassian.net.evil.example", [".atlassian.net"])).toBe(false);
    expect(hostAllowed("evilatlassian.net", [".atlassian.net"])).toBe(false);
    expect(hostAllowed("169.254.169.254", ["graph.microsoft.com"])).toBe(false);
    expect(hostAllowed("localhost", [".my.auvik.com"])).toBe(false);
  });

  it("rejects non-https URLs, embedded credentials and unexpected hosts", () => {
    expect(() => assertSafeUrl("http://cloud.tenable.com/x", ["cloud.tenable.com"], "T")).toThrow(/https/);
    expect(() => assertSafeUrl("https://user:pw@cloud.tenable.com/x", ["cloud.tenable.com"], "T")).toThrow(/credentials/);
    expect(() => assertSafeUrl("https://10.0.0.5/x", ["cloud.tenable.com"], "T")).toThrow(/not an expected host/);
    expect(() => assertSafeUrl("not a url", ["cloud.tenable.com"], "T")).toThrow(/not valid/);
    expect(assertSafeUrl("https://cloud.tenable.com/assets", ["cloud.tenable.com"], "T").pathname).toBe("/assets");
  });

  it("strips credentials from error text before it is stored or shown", () => {
    expect(redact("failed: Bearer eyJhbGciOi.abc.def-123 rejected")).toBe("failed: Bearer [redacted] rejected");
    expect(redact("X-ApiKeys accessKey=abc123; secretKey=def456;")).toBe("X-ApiKeys accessKey=[redacted]; secretKey=[redacted];");
    expect(redact("https://x.logic.azure.com/hook?sig=SeCrEt&api-version=1")).toContain("sig=[redacted]");
    expect(redact("Authorization: Basic dXNlcjpwYXNz")).toBe("Authorization: Basic [redacted]");
    expect(redact("x".repeat(1000))).toHaveLength(400);
  });
});
