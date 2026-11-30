import "server-only";
import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";
import { and, eq, isNotNull, isNull, lt, or } from "drizzle-orm";
import { formatDate } from "@/lib/format";
import { notify } from "@/server/connectors/teams";
import { getDb } from "@/server/db/client";
import { expiryWatches, type ExpiryWatchRow } from "@/server/db/schema";
import { daysUntil, EXPIRY_KIND_LABEL, expiryStage } from "./registers";

// Reads the expiry date of a TLS certificate by connecting to the host an
// Admin entered. The connection completes the TLS handshake, reads the
// certificate the server presents, and closes. No request is sent and nothing
// else the server says is read or returned.

/** A failure with a short, safe reason that can be shown and stored as is. */
export class CertCheckError extends Error {}

export type CertReading = { expiresAt: Date; issuer: string | null; subject: string | null };
export type CertChecker = (host: string, port: number) => Promise<CertReading>;

const TIMEOUT_MS = 8000;
const RECHECK_AFTER_MS = 20 * 3_600_000;
const HOSTNAME = /^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i;

/**
 * Accept a bare host name or IP address and a port, and nothing else: no
 * scheme, path, credentials, whitespace or port in the host field.
 */
export function validateCertTarget(host: unknown, port: unknown): { host: string; port: number } {
  const h = typeof host === "string" ? host.trim() : "";
  if (!h) throw new CertCheckError("Enter the host name to check.");
  if (net.isIP(h) === 0 && !HOSTNAME.test(h)) {
    throw new CertCheckError("Enter a host name or IP address only, without https:// or a path.");
  }
  const p = typeof port === "number" ? port : Number(port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) throw new CertCheckError("The port must be between 1 and 65535.");
  return { host: h.toLowerCase(), port: p };
}

/** Addresses that are never a real server: unspecified, link-local (cloud metadata lives there), multicast. */
export function isBlockedAddress(address: string): boolean {
  if (net.isIPv4(address)) {
    const [a, b] = address.split(".").map(Number);
    return a === 0 || (a === 169 && b === 254) || a >= 224;
  }
  const v6 = address.toLowerCase();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v6);
  if (mapped) return isBlockedAddress(mapped[1]);
  return v6 === "::" || /^fe[89ab]/.test(v6) || v6.startsWith("ff");
}

function reasonFor(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | null)?.code ?? "";
  if (code === "ECONNREFUSED") return "connection refused";
  if (code === "ETIMEDOUT") return "timed out";
  if (code === "ECONNRESET" || code === "EPIPE") return "connection closed by the server";
  if (code === "EHOSTUNREACH" || code === "ENETUNREACH") return "host unreachable";
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return "host name not found";
  if (code.startsWith("ERR_SSL") || code.startsWith("ERR_TLS") || code === "EPROTO") return "TLS handshake failed";
  return "could not connect";
}

function nameOf(name: tls.PeerCertificate["subject"] | undefined, prefer: "CN" | "O"): string | null {
  if (!name) return null;
  const pick = (value: string | string[] | undefined) => (Array.isArray(value) ? value[0] : value);
  const other = prefer === "CN" ? "O" : "CN";
  const text = pick(name[prefer]) ?? pick(name[other]);
  return text ? String(text).slice(0, 200) : null;
}

async function readCertificate(host: string, port: number): Promise<CertReading> {
  let address: string;
  try {
    ({ address } = await dns.lookup(host));
  } catch (error) {
    throw new CertCheckError(reasonFor(error));
  }
  if (isBlockedAddress(address)) throw new CertCheckError("that address cannot be checked");

  return new Promise<CertReading>((resolve, reject) => {
    // Connect to the address that was just checked, not the name again.
    // Verification is off on purpose: expired and internal-CA certificates
    // are exactly the ones worth reading, and nothing is sent over the link.
    const socket = tls.connect({
      host: address,
      port,
      servername: net.isIP(host) === 0 ? host : undefined,
      rejectUnauthorized: false,
    });
    const fail = (reason: string) => {
      socket.destroy();
      reject(new CertCheckError(reason));
    };
    socket.setTimeout(TIMEOUT_MS, () => fail("timed out"));
    socket.once("error", (error) => fail(reasonFor(error)));
    socket.once("secureConnect", () => {
      const certificate = socket.getPeerCertificate();
      socket.destroy();
      const expiresAt = certificate?.valid_to ? new Date(certificate.valid_to) : null;
      if (!expiresAt || Number.isNaN(expiresAt.getTime())) {
        reject(new CertCheckError("no certificate was presented"));
        return;
      }
      resolve({ expiresAt, issuer: nameOf(certificate.issuer, "O"), subject: nameOf(certificate.subject, "CN") });
    });
  });
}

/** Read the certificate presented on host:port. Rejects with a CertCheckError carrying a short reason. */
export async function checkCertificate(host: string, port: number): Promise<CertReading> {
  const target = validateCertTarget(host, port);
  let timer: NodeJS.Timeout | undefined;
  // The socket has its own timeout; this one also covers a slow name lookup.
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new CertCheckError("timed out")), TIMEOUT_MS + 500);
  });
  try {
    return await Promise.race([readCertificate(target.host, target.port), deadline]);
  } finally {
    clearTimeout(timer);
  }
}

export type CheckOutcome = { ok: true; reading: CertReading } | { ok: false; reason: string };

/**
 * Check one item and record the result. On failure the last known expiry
 * date is kept, with the reason alongside it.
 */
export async function checkAndStore(
  item: Pick<ExpiryWatchRow, "id" | "host" | "port">,
  now: Date,
  check: CertChecker = checkCertificate,
): Promise<CheckOutcome> {
  const db = getDb();
  try {
    const reading = await check(item.host ?? "", item.port ?? 443);
    db.update(expiryWatches)
      .set({
        expiresAt: reading.expiresAt,
        issuer: reading.issuer,
        subject: reading.subject,
        lastCheckedAt: now,
        lastError: null,
      })
      .where(eq(expiryWatches.id, item.id))
      .run();
    return { ok: true, reading };
  } catch (error) {
    const reason = error instanceof CertCheckError ? error.message : "could not connect";
    db.update(expiryWatches).set({ lastCheckedAt: now, lastError: reason }).where(eq(expiryWatches.id, item.id)).run();
    return { ok: false, reason };
  }
}

/** Re-read every automatically checked certificate that has not been checked in the last 20 hours. */
export async function runExpiryChecks(now: Date, check: CertChecker = checkCertificate) {
  const due = getDb()
    .select()
    .from(expiryWatches)
    .where(
      and(
        eq(expiryWatches.autoCheck, true),
        isNotNull(expiryWatches.host),
        or(isNull(expiryWatches.lastCheckedAt), lt(expiryWatches.lastCheckedAt, new Date(now.getTime() - RECHECK_AFTER_MS))),
      ),
    )
    .limit(50)
    .all();
  let failed = 0;
  for (const item of due) {
    const outcome = await checkAndStore(item, now, check);
    if (!outcome.ok) failed++;
  }
  return { checked: due.length, failed };
}

const MAX_PER_RUN = 5;

/**
 * Post one Teams message per item as it comes within 30 days, then 7 days,
 * then passes its expiry date. Each warning is sent once; if the date moves
 * out again (a renewal), the item starts over.
 */
export async function dispatchExpiryNotifications(now: Date) {
  const db = getDb();
  const t = now.getTime();
  const due: { item: ExpiryWatchRow; stage: number }[] = [];
  for (const item of db.select().from(expiryWatches).all()) {
    const stage = expiryStage(item.expiresAt, t);
    if (stage > item.notifiedStage) due.push({ item, stage });
    else if (stage < item.notifiedStage) {
      db.update(expiryWatches).set({ notifiedStage: stage }).where(eq(expiryWatches.id, item.id)).run();
    }
  }
  if (due.length === 0) return { sent: 0 };
  due.sort((a, b) => (a.item.expiresAt?.getTime() ?? 0) - (b.item.expiresAt?.getTime() ?? 0));

  for (const { item, stage } of due.slice(0, MAX_PER_RUN)) {
    const expiresAt = item.expiresAt as Date;
    const days = daysUntil(expiresAt, t);
    const what = EXPIRY_KIND_LABEL[item.kind];
    await notify({
      kind: "expiry",
      title:
        stage === 3
          ? `Expired: ${item.name}`
          : days <= 0
            ? `Expires today: ${item.name}`
            : `Expires in ${days} ${days === 1 ? "day" : "days"}: ${item.name}`,
      text:
        stage === 3
          ? `${what}${item.host ? ` on ${item.host}` : ""} has passed its expiry date.`
          : `${what}${item.host ? ` on ${item.host}` : ""} needs renewing.`,
      facts: [
        ["Expires", formatDate(expiresAt)],
        ...(item.owner ? ([["Owner", item.owner]] as [string, string][]) : []),
      ],
      path: "/registers?view=expiry",
    });
  }
  if (due.length > MAX_PER_RUN) {
    await notify({
      kind: "expiry",
      title: `${due.length - MAX_PER_RUN} more expiry dates need attention`,
      text: "Open the expiry register to see them all.",
      path: "/registers?view=expiry",
    });
  }
  for (const { item, stage } of due) {
    db.update(expiryWatches).set({ notifiedStage: stage }).where(eq(expiryWatches.id, item.id)).run();
  }
  return { sent: due.length };
}
