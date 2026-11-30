import { resolveProduct } from "@/server/domain/product";
import { guessAssetType, type AssetInput } from "../assets";
import type { ScannedFinding } from "../scanner";
import { at, list, text, type XmlNode } from "./xml";

// Element names follow the Qualys VM/PC API: Host List (v6), Host List
// Detection (v6) and KnowledgeBase (v4). Only ID, QID and TYPE are
// guaranteed to be present, so everything else is read defensively.

const parseDate = (value: string | undefined): Date | null => {
  if (!value) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
};

/** Qualys knowledge-base text is HTML. Reduce it to one plain paragraph. */
export function plainText(html: string | undefined, max = 600): string | null {
  if (!html) return null;
  const plain = html
    .replace(/<[^>]{0,200}>/g, " ")
    .replace(/&nbsp;/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!plain) return null;
  return plain.length > max ? `${plain.slice(0, max - 1).trimEnd()}…` : plain;
}

/** True for hosts reported by the Cloud Agent ("AGENT" in detections, "Cloud Agent" in the host list). */
export function isAgentHost(host: XmlNode): boolean {
  return /agent/i.test(text(host.TRACKING_METHOD) ?? "");
}

export function mapQualysHost(host: XmlNode): AssetInput | null {
  const id = text(host.ID);
  if (!id) return null;
  const fqdn = text(at(host, "DNS_DATA", "FQDN")) ?? text(host.DNS);
  const hostname =
    text(at(host, "DNS_DATA", "HOSTNAME")) ?? text(host.NETBIOS) ?? text(host.OS_HOSTNAME) ?? fqdn;
  const ip = text(host.IP);
  const os = text(host.OS);
  return {
    externalId: id,
    hostname: hostname ?? ip ?? null,
    fqdn: fqdn ?? null,
    ip: ip ?? null,
    os: os ?? null,
    type: os ? guessAssetType(os) : undefined,
  };
}

export type QualysKbEntry = {
  qid: string;
  title: string | null;
  category: string | null;
  cvss: number | null;
  cves: string[];
  solution: string | null;
  synopsis: string | null;
  exploitAvailable: boolean;
  vendorProduct: string | null;
};

const titleCase = (value: string) =>
  value
    .split(/[_\s]+/)
    .filter(Boolean)
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");

export function mapQualysKb(vuln: XmlNode): QualysKbEntry | null {
  const qid = text(vuln.QID);
  if (!qid) return null;
  const score = Number(text(at(vuln, "CVSS_V3", "BASE")) ?? text(at(vuln, "CVSS", "BASE")));
  const software = list(at(vuln, "SOFTWARE_LIST", "SOFTWARE"))[0];
  const vendor = software ? text(software.VENDOR) : undefined;
  const product = software ? text(software.PRODUCT) : undefined;
  const vendorProduct =
    product && product !== "None"
      ? titleCase(vendor && vendor !== "None" && !product.toLowerCase().startsWith(vendor.toLowerCase()) ? `${vendor} ${product}` : product)
      : null;
  return {
    qid,
    title: text(vuln.TITLE) ?? null,
    category: text(vuln.CATEGORY) ?? null,
    cvss: Number.isFinite(score) && score > 0 ? score : null,
    cves: list(at(vuln, "CVE_LIST", "CVE"))
      .map((c) => text(c.ID)?.toUpperCase())
      .filter((c): c is string => Boolean(c)),
    solution: plainText(text(vuln.SOLUTION), 1200),
    synopsis: plainText(text(vuln.CONSEQUENCE)) ?? plainText(text(vuln.DIAGNOSIS)),
    exploitAvailable: list(at(vuln, "CORRELATION", "EXPLOITS", "EXPLT_SRC")).length > 0,
    vendorProduct,
  };
}

/**
 * The app's severity band (1 low … 4 critical). Banding by CVSS keeps the
 * remediation deadlines comparable between scanners and in line with Cyber
 * Essentials, which sets its 14-day rule at CVSS 7 and above. Qualys's own
 * 1–5 severity is the fallback when the knowledge base has no CVSS score.
 */
export function qualysSeverity(cvss: number | null, qualysLevel: number): number {
  if (cvss != null) return cvss >= 9 ? 4 : cvss >= 7 ? 3 : cvss >= 4 ? 2 : 1;
  if (qualysLevel >= 5) return 4;
  if (qualysLevel === 4) return 3;
  if (qualysLevel === 3) return 2;
  return 1;
}

/**
 * One detection on one host. Returns null for anything the app does not
 * track: potential and information-gathered items, and detections that have
 * been ignored or disabled in Qualys.
 */
export function mapQualysDetection(
  host: XmlNode,
  detection: XmlNode,
  kb: Map<string, QualysKbEntry>,
  now: Date,
): ScannedFinding | null {
  const asset = mapQualysHost(host);
  const qid = text(detection.QID);
  if (!asset || !qid) return null;
  if ((text(detection.TYPE) ?? "").toLowerCase() !== "confirmed") return null;
  if (text(detection.IS_IGNORED) === "1" || text(detection.IS_DISABLED) === "1") return null;

  const entry = kb.get(qid);
  const status = (text(detection.STATUS) ?? "Active").toLowerCase();
  const state = status === "fixed" ? "fixed" : status === "re-opened" ? "reopened" : "open";
  const name = entry?.title ?? `QID ${qid}`;
  const qds = Number(text(detection.QDS));
  const port = Number(text(detection.PORT));

  return {
    asset,
    vulnerability: {
      externalId: qid,
      name,
      severity: qualysSeverity(entry?.cvss ?? null, Number(text(detection.SEVERITY) ?? 0)),
      cvss: entry?.cvss ?? null,
      vendorScore: Number.isFinite(qds) && qds > 0 ? qds : null,
      cves: entry?.cves ?? [],
      family: entry?.category ?? null,
      synopsis: entry?.synopsis ?? null,
      solution: entry?.solution ?? null,
      exploitAvailable: entry?.exploitAvailable ?? false,
      product: resolveProduct(name, [], entry?.vendorProduct),
    },
    port: Number.isFinite(port) && port > 0 ? port : 0,
    protocol: (text(detection.PROTOCOL) ?? "tcp").toLowerCase(),
    state,
    firstSeen: parseDate(text(detection.FIRST_FOUND_DATETIME)) ?? now,
    lastSeen: parseDate(text(detection.LAST_FOUND_DATETIME)) ?? now,
    fixedAt: state === "fixed" ? (parseDate(text(detection.LAST_FIXED_DATETIME)) ?? now) : null,
  };
}
