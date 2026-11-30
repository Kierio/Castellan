import "server-only";
import { getEnv } from "@/server/env";
import type { AssetInput } from "../assets";
import { assertSafeUrl, httpText } from "../http";
import { applyScan, purgeScanner, type ScannedFinding } from "../scanner";
import { ConnectorError, type Connector, type SyncSummary } from "../types";
import { demoQualysDetections, demoQualysHostList, demoQualysKnowledgeBase } from "./demo";
import { isAgentHost, mapQualysDetection, mapQualysHost, mapQualysKb, type QualysKbEntry } from "./map";
import { at, list, parseXml, text, type XmlNode } from "./xml";

const LABEL = "Qualys";
// API servers are qualysapi.<platform> on one of Qualys's own domains.
const ALLOW = [
  ".qualys.com", ".qualys.eu", ".qualys.it", ".qualys.in", ".qualys.ca",
  ".qualys.ae", ".qualys.co.uk", ".qualys.com.au", ".qualysksa.com",
];

// Versions current in late 2026. Qualys retires older ones on a published
// schedule, so check these against its "API versioning standards" page when
// a sync starts failing with an end-of-life error.
const HOST_LIST = "/api/6.0/fo/asset/host/";
const DETECTIONS = "/api/6.0/fo/asset/host/vm/detection/";
const KNOWLEDGE_BASE = "/api/4.0/fo/knowledge_base/vuln/";
const MAX_PAGES = 400;
const KB_BATCH = 300;

function baseUrl(): URL {
  const url = assertSafeUrl(getEnv().QUALYS_API_URL ?? "", ALLOW, LABEL);
  if (!url.hostname.toLowerCase().startsWith("qualysapi.")) {
    throw new ConnectorError(`${LABEL}: QUALYS_API_URL must be your platform's API server (it starts with qualysapi.).`);
  }
  return url;
}

/** One API call. Parameters travel in the request body, never the URL. */
async function call(path: string, params: Record<string, string>): Promise<XmlNode> {
  const env = getEnv();
  const auth = Buffer.from(`${env.QUALYS_USERNAME}:${env.QUALYS_PASSWORD}`).toString("base64");
  const body = await httpText(`${baseUrl().origin}${path}`, {
    label: LABEL,
    allowHosts: ALLOW,
    method: "POST",
    form: params,
    accept: "application/xml",
    // Qualys rejects API calls that lack this header.
    headers: { Authorization: `Basic ${auth}`, "X-Requested-With": "SecAnalyst" },
    timeoutMs: 180_000,
    conflictMeansThrottled: true,
  });
  return readResponse(body);
}

/** Parse a response, turning Qualys's in-body error format into an error. */
export function readResponse(body: string): XmlNode {
  let doc: XmlNode;
  try {
    // RESULTS holds raw scan output: large, and nothing here uses it.
    doc = parseXml(body, { skipText: ["RESULTS"] });
  } catch (error) {
    throw new ConnectorError(`${LABEL}: ${error instanceof Error ? error.message : "unreadable response"}`);
  }
  const failure = at(doc, "SIMPLE_RETURN", "RESPONSE");
  if (failure && text(at(failure, "CODE"))) {
    throw new ConnectorError(`${LABEL}: ${text(at(failure, "TEXT")) ?? `error ${text(at(failure, "CODE"))}`}`);
  }
  return doc;
}

/**
 * Fetch every page of a list call. When a response is truncated, Qualys adds
 * a WARNING whose URL carries the parameters for the next page (id_min).
 */
async function callAll(path: string, params: Record<string, string>, root: string): Promise<XmlNode[]> {
  const pages: XmlNode[] = [];
  let next: Record<string, string> | null = params;
  for (let page = 0; next; page++) {
    if (page >= MAX_PAGES) throw new ConnectorError(`${LABEL}: more than ${MAX_PAGES} pages returned; stopping.`);
    const doc = await call(path, next);
    pages.push(doc);
    next = nextPageParams(doc, root);
  }
  return pages;
}

/** Parameters for the following page, or null on the last one. Exported for tests. */
export function nextPageParams(doc: XmlNode, root: string): Record<string, string> | null {
  const url = text(at(doc, root, "RESPONSE", "WARNING", "URL"));
  if (!url) return null;
  try {
    // Only the parameters are used. The request still goes to the configured server.
    return Object.fromEntries(new URL(url).searchParams);
  } catch {
    throw new ConnectorError(`${LABEL}: could not read the link to the next page of results.`);
  }
}

export type QualysPayload = { hosts: XmlNode[]; detections: XmlNode[]; knowledgeBase: XmlNode[] };

const hostsIn = (doc: XmlNode, root: string) => list(at(doc, root, "RESPONSE", "HOST_LIST", "HOST"));

function qidsIn(pages: XmlNode[]): string[] {
  const qids = new Set<string>();
  for (const doc of pages) {
    for (const host of hostsIn(doc, "HOST_LIST_VM_DETECTION_OUTPUT")) {
      for (const detection of list(at(host, "DETECTION_LIST", "DETECTION"))) {
        const qid = text(detection.QID);
        if (qid) qids.add(qid);
      }
    }
  }
  return [...qids];
}

async function fetchLive(now: Date): Promise<QualysPayload> {
  const hosts = await callAll(HOST_LIST, { action: "list", details: "Basic", truncation_limit: "1000" }, "HOST_LIST_OUTPUT");
  const common = { action: "list", show_qds: "1", truncation_limit: "500" };
  // Everything currently open, however old …
  const open = await callAll(DETECTIONS, { ...common, status: "New,Active,Re-Opened" }, "HOST_LIST_VM_DETECTION_OUTPUT");
  // … plus what was fixed in the last 90 days, for remediation statistics.
  const since = new Date(now.getTime() - 90 * 86_400_000).toISOString().slice(0, 10);
  const fixed = await callAll(
    DETECTIONS,
    { ...common, status: "Fixed", detection_updated_since: since },
    "HOST_LIST_VM_DETECTION_OUTPUT",
  );
  const detections = [...open, ...fixed];

  const qids = qidsIn(detections);
  const knowledgeBase: XmlNode[] = [];
  for (let i = 0; i < qids.length; i += KB_BATCH) {
    knowledgeBase.push(
      await call(KNOWLEDGE_BASE, { action: "list", details: "All", ids: qids.slice(i, i + KB_BATCH).join(",") }),
    );
  }
  return { hosts, detections, knowledgeBase };
}

function demoPayload(now: Date): QualysPayload {
  const detections = [readResponse(demoQualysDetections(now, "open")), readResponse(demoQualysDetections(now, "fixed"))];
  return {
    hosts: [readResponse(demoQualysHostList())],
    detections,
    knowledgeBase: [readResponse(demoQualysKnowledgeBase(qidsIn(detections)))],
  };
}

/** Write one sync's worth of Qualys data. Exported for tests. */
export function applyQualys(payload: QualysPayload, now: Date): SyncSummary {
  const kb = new Map<string, QualysKbEntry>();
  for (const doc of payload.knowledgeBase) {
    for (const vuln of list(at(doc, "KNOWLEDGE_BASE_VULN_LIST_OUTPUT", "RESPONSE", "VULN_LIST", "VULN"))) {
      const entry = mapQualysKb(vuln);
      if (entry) kb.set(entry.qid, entry);
    }
  }

  const hosts = payload.hosts.flatMap((doc) => hostsIn(doc, "HOST_LIST_OUTPUT"));
  const findings: ScannedFinding[] = [];
  for (const doc of payload.detections) {
    for (const host of hostsIn(doc, "HOST_LIST_VM_DETECTION_OUTPUT")) {
      for (const detection of list(at(host, "DETECTION_LIST", "DETECTION"))) {
        const finding = mapQualysDetection(host, detection, kb, now);
        if (finding) findings.push(finding);
      }
    }
  }

  const summary = applyScan(
    "qualys",
    { assets: hosts.map(mapQualysHost).filter((a): a is AssetInput => a !== null), findings },
    now,
  );
  return { ...summary, agents: hosts.filter(isAgentHost).length };
}

export const qualys: Connector = {
  id: "qualys",
  intervalMinutes: 360,
  hasDemo: true,
  isEnabled: () => getEnv().vulnScanner === "qualys",
  isConfigured() {
    const env = getEnv();
    return Boolean(env.QUALYS_API_URL && env.QUALYS_USERNAME && env.QUALYS_PASSWORD);
  },
  async test() {
    await call(HOST_LIST, { action: "list", truncation_limit: "1" });
    try {
      await call(KNOWLEDGE_BASE, { action: "list", details: "Basic", id_min: "1", id_max: "100" });
    } catch (error) {
      const reason = error instanceof Error ? error.message : "unknown error";
      throw new ConnectorError(
        `${LABEL}: hosts are readable but the KnowledgeBase is not (${reason}). Ask Qualys to enable KnowledgeBase API access for the subscription.`,
      );
    }
    return "Connected. Hosts and the KnowledgeBase are readable.";
  },
  async sync(mode, { now }) {
    return applyQualys(mode === "live" ? await fetchLive(now) : demoPayload(now), now);
  },
  purge() {
    purgeScanner("qualys");
  },
};
