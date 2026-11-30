import { demoHosts, type DemoHost } from "../demo/org";
import { DEMO_VULNS, demoFindings, type DemoVuln } from "../demo/vulns";

// Demo responses in the shape of the Qualys XML APIs, built from the same
// fictional estate as the Tenable demo.
//
// One deliberate difference: this models an agent-only rollout. The Cloud
// Agent runs on Windows and Linux machines, so switches, firewalls, access
// points, printers and hypervisor hosts are not covered and their findings
// do not appear. That is what an agent-only estate really looks like, and
// the coverage view shows the resulting gap.

const AGENT_GROUPS = new Set<DemoHost["group"]>(["laptop", "desktop", "winserver", "linux", "azure"]);

/** Hosts that would have a Qualys Cloud Agent in the demo estate. */
export const hasDemoAgent = (h: DemoHost) => h.inTenable && AGENT_GROUPS.has(h.group);

const esc = (value: string) => value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const cdata = (value: string) => `<![CDATA[${value.replace(/]]>/g, "]]]]><![CDATA[>")}]]>`;
const stamp = (date: Date) => date.toISOString().replace(/\.\d{3}Z$/, "Z");
const qidOf = (entry: DemoVuln) => String(entry.id - 530_000);
const hostId = (h: DemoHost) => String(4_100_000 + demoHosts().indexOf(h));
/** Qualys rates severity 1–5; the demo list uses 1–4. */
const QUALYS_LEVEL = { 1: 2, 2: 3, 3: 4, 4: 5 } as const;

function hostXml(h: DemoHost, inner = ""): string {
  return [
    "<HOST>",
    `<ID>${hostId(h)}</ID>`,
    `<IP>${h.ip}</IP>`,
    "<TRACKING_METHOD>AGENT</TRACKING_METHOD>",
    `<OS>${cdata(h.os)}</OS>`,
    `<DNS>${cdata(h.fqdn)}</DNS>`,
    `<DNS_DATA><HOSTNAME>${cdata(h.name)}</HOSTNAME><FQDN>${cdata(h.fqdn)}</FQDN></DNS_DATA>`,
    `<NETBIOS>${cdata(h.name.toUpperCase())}</NETBIOS>`,
    inner,
    "</HOST>",
  ].join("");
}

const wrap = (root: string, body: string) =>
  `<?xml version="1.0" encoding="UTF-8" ?>\n<!DOCTYPE ${root} SYSTEM "https://qualysapi.example/dtd/output.dtd">\n<${root}><RESPONSE><DATETIME>${stamp(new Date())}</DATETIME>${body}</RESPONSE></${root}>`;

/** Demo response for the Host List API. */
export function demoQualysHostList(): string {
  const hosts = demoHosts().filter(hasDemoAgent);
  return wrap("HOST_LIST_OUTPUT", `<HOST_LIST>${hosts.map((h) => hostXml(h)).join("")}</HOST_LIST>`);
}

/** Demo response for the Host List Detection API: open detections, or those fixed recently. */
export function demoQualysDetections(now: Date, which: "open" | "fixed"): string {
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const ago = (days: number) => stamp(new Date(today.getTime() - days * 86_400_000));
  const byHost = new Map<DemoHost, string[]>();

  for (const { entry, host, ageDays, fixed, fixedDaysAgo } of demoFindings(hasDemoAgent)) {
    if (fixed !== (which === "fixed")) continue;
    const qds = Math.round((entry.vpr ?? entry.cvss) * 10);
    const detection = [
      "<DETECTION>",
      `<QID>${qidOf(entry)}</QID>`,
      "<TYPE>Confirmed</TYPE>",
      `<SEVERITY>${QUALYS_LEVEL[entry.sev]}</SEVERITY>`,
      entry.port ? `<PORT>${entry.port}</PORT><PROTOCOL>${entry.protocol ?? "tcp"}</PROTOCOL>` : "",
      "<SSL>0</SSL>",
      `<RESULTS>${cdata("Detected by the Cloud Agent.")}</RESULTS>`,
      `<STATUS>${fixed ? "Fixed" : ageDays < 2 ? "New" : "Active"}</STATUS>`,
      `<FIRST_FOUND_DATETIME>${ago(ageDays)}</FIRST_FOUND_DATETIME>`,
      `<LAST_FOUND_DATETIME>${fixed ? ago(fixedDaysAgo) : stamp(now)}</LAST_FOUND_DATETIME>`,
      `<QDS severity="${qds >= 90 ? "CRITICAL" : qds >= 70 ? "HIGH" : qds >= 40 ? "MEDIUM" : "LOW"}">${qds}</QDS>`,
      fixed ? `<LAST_FIXED_DATETIME>${ago(fixedDaysAgo)}</LAST_FIXED_DATETIME>` : "",
      "<IS_IGNORED>0</IS_IGNORED><IS_DISABLED>0</IS_DISABLED>",
      "</DETECTION>",
    ].join("");
    byHost.set(host, [...(byHost.get(host) ?? []), detection]);
  }

  const hosts = [...byHost.entries()].map(([h, detections]) =>
    hostXml(h, `<DETECTION_LIST>${detections.join("")}</DETECTION_LIST>`),
  );
  return wrap("HOST_LIST_VM_DETECTION_OUTPUT", `<!-- keep-alive --><HOST_LIST>${hosts.join("")}</HOST_LIST>`);
}

/** Demo response for the KnowledgeBase API. */
export function demoQualysKnowledgeBase(qids: string[]): string {
  const wanted = new Set(qids);
  const vulns = DEMO_VULNS.filter((entry) => wanted.has(qidOf(entry))).map((entry) => {
    const cpe = entry.cpe?.[0]?.replace(/^cpe:\//, "").split(":");
    return [
      "<VULN>",
      `<QID>${qidOf(entry)}</QID>`,
      "<VULN_TYPE>Vulnerability</VULN_TYPE>",
      `<SEVERITY_LEVEL>${QUALYS_LEVEL[entry.sev]}</SEVERITY_LEVEL>`,
      `<TITLE>${cdata(entry.name)}</TITLE>`,
      `<CATEGORY>${esc(entry.family)}</CATEGORY>`,
      "<PATCHABLE>1</PATCHABLE>",
      cpe && cpe[0] === "a"
        ? `<SOFTWARE_LIST><SOFTWARE><PRODUCT>${cdata(cpe[2])}</PRODUCT><VENDOR>${cdata(cpe[1])}</VENDOR></SOFTWARE></SOFTWARE_LIST>`
        : "",
      entry.cves?.length
        ? `<CVE_LIST>${entry.cves.map((c) => `<CVE><ID>${cdata(c)}</ID><URL>${cdata(`https://www.cve.org/CVERecord?id=${c}`)}</URL></CVE>`).join("")}</CVE_LIST>`
        : "",
      `<DIAGNOSIS>${cdata(`<P>${entry.synopsis}</P>`)}</DIAGNOSIS>`,
      `<CONSEQUENCE>${cdata(`<P>${entry.synopsis}</P>`)}</CONSEQUENCE>`,
      `<SOLUTION>${cdata(`<P>${entry.solution}</P>`)}</SOLUTION>`,
      `<CVSS_V3><BASE>${entry.cvss.toFixed(1)}</BASE></CVSS_V3>`,
      entry.exploit
        ? `<CORRELATION><EXPLOITS><EXPLT_SRC><SRC_NAME>${cdata("Demo exploit feed")}</SRC_NAME></EXPLT_SRC></EXPLOITS></CORRELATION>`
        : "",
      "</VULN>",
    ].join("");
  });
  return wrap("KNOWLEDGE_BASE_VULN_LIST_OUTPUT", `<VULN_LIST>${vulns.join("")}</VULN_LIST>`);
}
