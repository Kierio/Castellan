import { sql } from "drizzle-orm";
import { beforeAll, describe, expect, it } from "vitest";
import { applyQualys, nextPageParams, readResponse } from "@/server/connectors/qualys";
import { demoQualysDetections, demoQualysHostList, demoQualysKnowledgeBase } from "@/server/connectors/qualys/demo";
import { mapQualysDetection, mapQualysKb, plainText, qualysSeverity } from "@/server/connectors/qualys/map";
import { at, list, parseXml, text } from "@/server/connectors/qualys/xml";
import { handoverScanner, purgeScanner } from "@/server/connectors/scanner";
import { applyTenable } from "@/server/connectors/tenable";
import { demoTenableAssets, demoTenableVulns } from "@/server/connectors/tenable/demo";
import { createTestDb, setDbForTests, type Db } from "@/server/db/client";
import { assets, auditLog, exceptions, findings, remediationVulns, remediations, vulnerabilities } from "@/server/db/schema";
import { fixKeyOf, globMatch, productFromCpe, resolveProduct } from "@/server/domain/product";
import { isDue } from "@/server/sync/scheduler";

const NOW = new Date(2026, 10, 29, 10, 0, 0);

describe("working out which product a fix applies to", () => {
  it("reads the product from a versioned title", () => {
    expect(resolveProduct("Mozilla Firefox < 131.0.2 Use After Free")).toBe("Mozilla Firefox");
    expect(resolveProduct("7-Zip < 24.09 Mark-of-the-Web Bypass")).toBe("7-Zip");
    expect(resolveProduct("Google Chrome Prior to 124.0.6367.201 Multiple Vulnerabilities")).toBe("Google Chrome");
  });

  it("falls back to what the scanner says is affected, then to looser title patterns", () => {
    expect(resolveProduct("Fortinet FortiOS SSL-VPN Heap Buffer Overflow (FG-IR-23-097)", ["cpe:/o:fortinet:fortios"])).toBe("Fortinet FortiOS");
    expect(resolveProduct("VMware ESXi Authentication Bypass", ["cpe:2.3:o:vmware:esxi:8.0:*:*:*:*:*:*:*"])).toBe("VMware ESXi");
    expect(resolveProduct("Something vague", [], "Adobe Acrobat Reader")).toBe("Adobe Acrobat Reader");
    expect(resolveProduct("Security Updates for Windows 11 (November 2026)")).toBe("Windows 11");
    expect(resolveProduct("Zoom Client for Meetings Multiple Vulnerabilities")).toBe("Zoom Client for Meetings");
  });

  it("does not group settings, end-of-life systems or general-purpose operating systems", () => {
    expect(resolveProduct("SMB Signing not required")).toBeNull();
    expect(resolveProduct("TLS Version 1.0 Protocol Detection")).toBeNull();
    expect(resolveProduct("Microsoft Windows Server 2012 R2 SEoL", ["cpe:/o:microsoft:windows_server_2012"])).toBeNull();
    expect(resolveProduct("Microsoft SQL Server Unsupported Version Detection", ["cpe:/a:microsoft:sql_server"])).toBeNull();
    expect(resolveProduct("Windows Print Spooler Remote Code Execution", ["cpe:/o:microsoft:windows"])).toBeNull();
    expect(productFromCpe("cpe:/h:hp:laserjet")).toBeNull();
  });

  it("makes a stable key and matches wildcard patterns", () => {
    expect(fixKeyOf("  Google   Chrome ")).toBe("google chrome");
    expect(globMatch("HL-SQL*", "hl-sql01")).toBe(true);
    expect(globMatch("*chrome*", "Google Chrome")).toBe(true);
    expect(globMatch("server", "servers")).toBe(false);
    // Characters with a special meaning in patterns are taken literally.
    expect(globMatch("a.c", "abc")).toBe(false);
    expect(globMatch("(x)+", "(x)+")).toBe(true);
  });
});

describe("Qualys XML responses", () => {
  it("reads nested and repeated elements, CDATA and entities, and ignores attributes and comments", () => {
    const doc = parseXml(
      `<?xml version="1.0"?><!DOCTYPE A SYSTEM "https://example/dtd"><A><!-- keep-alive --><B id="1"><C><![CDATA[x < y]]></C><C>R&amp;D</C></B><B><D severity="HIGH">95</D></B></A>`,
    );
    const b = list(at(doc, "A", "B"));
    expect(b).toHaveLength(2);
    expect(b[0].C).toEqual(["x < y", "R&D"]);
    expect(text(b[1].D)).toBe("95");
    expect(text(at(doc, "A", "missing", "deeper"))).toBeUndefined();
  });

  it("drops the text of elements it is told to skip", () => {
    const doc = parseXml("<A><RESULTS>huge raw output</RESULTS><QID>1</QID></A>", { skipText: ["RESULTS"] });
    expect(text(at(doc, "A", "RESULTS"))).toBeUndefined();
    expect(text(at(doc, "A", "QID"))).toBe("1");
  });

  it("refuses malformed XML and entities it does not know", () => {
    expect(() => parseXml("<A><B></A>")).toThrow(/not well-formed/);
    expect(() => parseXml(`<!DOCTYPE A [<!ENTITY boom "x">]><A>&boom;</A>`)).toThrow(/not well-formed/);
  });

  it("turns an in-body error into an error, without echoing the body", () => {
    const body = "<SIMPLE_RETURN><RESPONSE><DATETIME>x</DATETIME><CODE>2000</CODE><TEXT>Bad Login/Password</TEXT></RESPONSE></SIMPLE_RETURN>";
    expect(() => readResponse(body)).toThrow("Qualys: Bad Login/Password");
    expect(() => readResponse("<html>not xml")).toThrow(/^Qualys: /);
  });

  it("finds the parameters for the next page in a truncation warning", () => {
    const page = readResponse(
      `<HOST_LIST_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>5</ID></HOST></HOST_LIST><WARNING><CODE>1980</CODE><TEXT>1 record limit exceeded</TEXT><URL><![CDATA[https://qualysapi.qualys.eu/api/6.0/fo/asset/host/?action=list&truncation_limit=1&id_min=6]]></URL></WARNING></RESPONSE></HOST_LIST_OUTPUT>`,
    );
    expect(nextPageParams(page, "HOST_LIST_OUTPUT")).toEqual({ action: "list", truncation_limit: "1", id_min: "6" });
    expect(nextPageParams(readResponse(demoQualysHostList()), "HOST_LIST_OUTPUT")).toBeNull();
  });
});

describe("Qualys mapping", () => {
  const host = parseXml("<HOST><ID>77</ID><IP>10.20.10.14</IP><TRACKING_METHOD>AGENT</TRACKING_METHOD><OS>Windows Server 2019 Standard</OS><DNS_DATA><HOSTNAME>HL-APP01</HOSTNAME><FQDN>hl-app01.corp.example</FQDN></DNS_DATA></HOST>").HOST as never;
  const detection = (extra: string) =>
    parseXml(`<DETECTION><QID>376157</QID><TYPE>Confirmed</TYPE><SEVERITY>5</SEVERITY><PORT>8443</PORT><PROTOCOL>TCP</PROTOCOL><STATUS>Re-Opened</STATUS><FIRST_FOUND_DATETIME>2026-08-01T00:00:00Z</FIRST_FOUND_DATETIME><QDS severity="CRITICAL">95</QDS>${extra}</DETECTION>`).DETECTION as never;
  const kbEntry = mapQualysKb(
    parseXml(`<VULN><QID>376157</QID><TITLE><![CDATA[Apache Log4j Remote Code Execution (Log4Shell)]]></TITLE><CATEGORY>Local</CATEGORY><SOFTWARE_LIST><SOFTWARE><PRODUCT>log4j</PRODUCT><VENDOR>apache</VENDOR></SOFTWARE></SOFTWARE_LIST><CVE_LIST><CVE><ID>cve-2021-44228</ID></CVE></CVE_LIST><SOLUTION><![CDATA[<P>Upgrade to <B>2.17.1</B>.</P>]]></SOLUTION><CVSS_V3><BASE>10.0</BASE></CVSS_V3><CORRELATION><EXPLOITS><EXPLT_SRC><SRC_NAME>x</SRC_NAME></EXPLT_SRC></EXPLOITS></CORRELATION></VULN>`).VULN as never,
  )!;
  const kb = new Map([[kbEntry.qid, kbEntry]]);

  it("maps a confirmed detection using the knowledge base", () => {
    const m = mapQualysDetection(host, detection(""), kb, NOW)!;
    expect(m.asset).toMatchObject({ externalId: "77", hostname: "HL-APP01", ip: "10.20.10.14", type: "server" });
    expect(m.vulnerability).toMatchObject({
      externalId: "376157",
      severity: 4,
      cvss: 10,
      vendorScore: 95,
      cves: ["CVE-2021-44228"],
      exploitAvailable: true,
      solution: "Upgrade to 2.17.1 .",
      product: "Apache Log4j",
    });
    expect(m).toMatchObject({ port: 8443, protocol: "tcp", state: "reopened", fixedAt: null });
    expect(m.firstSeen.toISOString()).toBe("2026-08-01T00:00:00.000Z");
  });

  it("skips potential, ignored and disabled detections", () => {
    expect(mapQualysDetection(host, parseXml("<D><QID>1</QID><TYPE>Potential</TYPE></D>").D as never, kb, NOW)).toBeNull();
    expect(mapQualysDetection(host, parseXml("<D><QID>1</QID><TYPE>Info</TYPE></D>").D as never, kb, NOW)).toBeNull();
    expect(mapQualysDetection(host, detection("<IS_IGNORED>1</IS_IGNORED>"), kb, NOW)).toBeNull();
    expect(mapQualysDetection(host, detection("<IS_DISABLED>1</IS_DISABLED>"), kb, NOW)).toBeNull();
  });

  it("bands severity by CVSS, falling back to Qualys's own level", () => {
    expect([9.8, 7.0, 6.9, 0.1].map((score) => qualysSeverity(score, 1))).toEqual([4, 3, 2, 1]);
    expect([5, 4, 3, 2, 1].map((level) => qualysSeverity(null, level))).toEqual([4, 3, 2, 1, 1]);
  });

  it("reduces knowledge-base HTML to plain text", () => {
    expect(plainText("<P>First.<BR>Second&nbsp;part.</P>")).toBe("First. Second part.");
    expect(plainText("x".repeat(700))?.length).toBe(600);
    expect(plainText(undefined)).toBeNull();
  });
});

function qualysDemoPayload(now: Date) {
  const detections = [readResponse(demoQualysDetections(now, "open")), readResponse(demoQualysDetections(now, "fixed"))];
  const qids = new Set<string>();
  for (const doc of detections) {
    for (const h of list(at(doc, "HOST_LIST_VM_DETECTION_OUTPUT", "RESPONSE", "HOST_LIST", "HOST"))) {
      for (const d of list(at(h, "DETECTION_LIST", "DETECTION"))) qids.add(text(d.QID) as string);
    }
  }
  return {
    hosts: [readResponse(demoQualysHostList())],
    detections,
    knowledgeBase: [readResponse(demoQualysKnowledgeBase([...qids]))],
  };
}

describe("Qualys sync (agent-only demo estate)", () => {
  let db: Db;
  beforeAll(() => {
    db = createTestDb();
    setDbForTests(db);
  });

  it("loads agent hosts and their findings, and nothing for devices that cannot run an agent", () => {
    const summary = applyQualys(qualysDemoPayload(NOW), NOW);
    expect(summary.assets).toBeGreaterThan(90);
    expect(summary.agents).toBe(summary.assets);
    expect(summary.open).toBeGreaterThan(50);
    expect(summary.fixed).toBeGreaterThan(0);
    const vulns = db.select().from(vulnerabilities).all();
    expect(vulns.every((v) => v.source === "qualys")).toBe(true);
    // The firewall's FortiOS vulnerabilities are invisible to an agent-only rollout.
    expect(vulns.some((v) => v.name.includes("FortiOS"))).toBe(false);
    expect(db.select().from(assets).all().some((a) => a.key === "hl-fw01")).toBe(false);
    expect(vulns.find((v) => v.name.includes("Log4j"))).toMatchObject({ product: "Apache Log4j", cves: ["CVE-2021-44228"] });
  });

  it("is idempotent", () => {
    const before = db.select().from(findings).all().length;
    const later = new Date(NOW.getTime() + 86_400_000);
    applyQualys(qualysDemoPayload(later), later);
    expect(db.select().from(findings).all().length).toBe(before);
  });
});

describe("changing scanner", () => {
  let db: Db;
  let log4jOld: number;
  let chromeOld: number;
  let smbOld: number;
  beforeAll(() => {
    db = createTestDb();
    setDbForTests(db);
    applyTenable({ assets: demoTenableAssets(), vulns: demoTenableVulns(NOW) }, NOW);
    const id = (externalId: string) =>
      db.select().from(vulnerabilities).where(sql`${vulnerabilities.externalId} = ${externalId}`).get()!.id;
    log4jOld = id("900101");
    chromeOld = id("900202");
    smbOld = id("900306"); // "SMB Signing not required": no CVE, so nothing to match on

    // What the analyst has recorded against Tenable's findings.
    const item = db
      .insert(remediations)
      .values({ ref: "REM-0001", title: "Log4Shell", owner: "Infrastructure", jiraKey: "SEC-7", createdAt: NOW, createdBy: "Analyst" })
      .returning()
      .get();
    db.insert(remediationVulns).values({ remediationId: item.id, vulnerabilityId: log4jOld, addedAt: NOW }).run();
    const orphan = db
      .insert(remediations)
      .values({ ref: "REM-0002", title: "SMB signing", owner: "Infrastructure", createdAt: NOW, createdBy: "Analyst" })
      .returning()
      .get();
    db.insert(remediationVulns).values({ remediationId: orphan.id, vulnerabilityId: smbOld, addedAt: NOW }).run();
    const exception = { justification: "Legacy app", approver: "IT Director", expiresAt: new Date(NOW.getTime() + 30 * 86_400_000), createdAt: NOW, createdBy: "Analyst" };
    db.insert(exceptions).values({ ...exception, vulnerabilityId: chromeOld }).run();
    db.insert(exceptions).values({ ...exception, vulnerabilityId: smbOld, justification: "Old NAS" }).run();
    // Tenable first saw Log4Shell a year ago.
    db.run(sql`UPDATE finding SET firstSeen = ${NOW.getTime() - 365 * 86_400_000} WHERE vulnerabilityId = ${log4jOld}`);
  });

  it("carries remediation items, exceptions and first-seen dates across by CVE", () => {
    applyQualys(qualysDemoPayload(NOW), NOW);
    const summary = handoverScanner("tenable", "qualys", "tester");
    expect(summary).toMatchObject({ remediationsRelinked: 1, remediationsUnmatched: 1, exceptionsCarried: 1, exceptionsUnmatched: 1 });
    expect(summary.firstSeenKept).toBeGreaterThan(0);

    const left = db.select().from(vulnerabilities).all();
    expect(left.every((v) => v.source === "qualys")).toBe(true);

    const log4jNew = left.find((v) => v.cves.includes("CVE-2021-44228"))!;
    const links = db.select().from(remediationVulns).all();
    expect(links).toEqual([expect.objectContaining({ vulnerabilityId: log4jNew.id })]);
    // The clock did not restart.
    const oldest = db.get<{ t: number }>(sql`SELECT min(firstSeen) AS t FROM finding WHERE vulnerabilityId = ${log4jNew.id}`)!.t;
    expect(oldest).toBe(NOW.getTime() - 365 * 86_400_000);

    // Both items survive; the unmatched one says why it is no longer tracked.
    const items = db.select().from(remediations).orderBy(remediations.id).all();
    expect(items.map((i) => i.ref)).toEqual(["REM-0001", "REM-0002"]);
    expect(items[0].jiraKey).toBe("SEC-7");
    expect(items[1].notes).toMatch(/Scanner changed from Tenable to Qualys/);

    const carried = db.select().from(exceptions).all();
    expect(carried).toHaveLength(1);
    expect(left.find((v) => v.id === carried[0].vulnerabilityId)?.name).toMatch(/Chrome/);
    expect(carried[0]).toMatchObject({ approver: "IT Director", justification: "Legacy app" });

    // Nothing was dropped silently.
    const audited = db.select().from(auditLog).all().map((a) => a.action);
    expect(audited).toEqual(expect.arrayContaining(["scanner.exception_not_carried", "scanner.remediation_unmatched", "scanner.handover"]));
    const lost = db.select().from(auditLog).where(sql`${auditLog.action} = 'scanner.exception_not_carried'`).get()!;
    expect(lost.detail).toContain("Old NAS");
  });

  it("removes a scanner's own remediation items when its data is purged outright (demo to live)", () => {
    purgeScanner("qualys");
    expect(db.select().from(vulnerabilities).all()).toEqual([]);
    expect(db.select().from(findings).all()).toEqual([]);
    // REM-0001 covered only Qualys data and goes with it; REM-0002 was already unlinked and is left for a person to close.
    expect(db.select().from(remediations).all().map((i) => i.ref)).toEqual(["REM-0002"]);
  });
});

describe("when a connector is due to run", () => {
  const now = Date.now();
  const later = new Date(now + 6 * 3_600_000);
  it("follows the schedule while nothing has changed", () => {
    expect(isDue(undefined, "demo", now)).toBe(true);
    expect(isDue({ mode: "demo", nextRunAt: null }, "demo", now)).toBe(true);
    expect(isDue({ mode: "demo", nextRunAt: later }, "demo", now)).toBe(false);
    expect(isDue({ mode: "demo", nextRunAt: new Date(now - 1) }, "demo", now)).toBe(true);
  });
  it("runs straight away when the mode has changed, whatever the schedule says", () => {
    // Credentials added: demo data must give way to live data now, not in six hours.
    expect(isDue({ mode: "demo", nextRunAt: later }, "live", now)).toBe(true);
    // Scanner switched: the old one must hand over and the new one must start.
    expect(isDue({ mode: "live", nextRunAt: later }, "off", now)).toBe(true);
    expect(isDue({ mode: "off", nextRunAt: later }, "live", now)).toBe(true);
  });
});
