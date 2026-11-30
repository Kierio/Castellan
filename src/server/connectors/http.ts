import "server-only";
import { ConnectorError } from "./types";

type Options = {
  /** Name used in error messages, e.g. "Tenable". */
  label: string;
  /**
   * Hosts this call may reach. An entry starting with "." matches that suffix.
   * Requests to anything else are refused before they leave the server.
   */
  allowHosts: string[];
  method?: "GET" | "POST";
  headers?: Record<string, string>;
  body?: unknown;
  /** Sent as application/x-www-form-urlencoded. Use instead of `body`. */
  form?: Record<string, string>;
  accept?: string;
  timeoutMs?: number;
  retries?: number;
  /**
   * Treat HTTP 409 as "slow down" (Qualys signals its rate and concurrency
   * limits this way) and wait for the time the response asks for.
   */
  conflictMeansThrottled?: boolean;
};

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

export function hostAllowed(hostname: string, allowHosts: string[]): boolean {
  const host = hostname.toLowerCase();
  return allowHosts.some((allowed) => {
    const a = allowed.toLowerCase();
    return a.startsWith(".") ? host.endsWith(a) && host.length > a.length : host === a;
  });
}

/** Check a configured URL: https only, expected host, no embedded credentials. */
export function assertSafeUrl(raw: string, allowHosts: string[], label: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ConnectorError(`${label}: the configured URL is not valid.`);
  }
  if (url.protocol !== "https:") throw new ConnectorError(`${label}: the URL must use https.`);
  if (url.username || url.password) {
    throw new ConnectorError(`${label}: the URL must not contain credentials.`);
  }
  if (!hostAllowed(url.hostname, allowHosts)) {
    throw new ConnectorError(`${label}: host ${url.hostname} is not an expected host for this connector.`);
  }
  return url;
}

/** Pull a short human-readable reason out of a vendor error body. */
function vendorMessage(text: string): string {
  // Qualys: <SIMPLE_RETURN><RESPONSE><CODE>1965</CODE><TEXT>…</TEXT>
  const xml = /<TEXT>([^<]{1,240})<\/TEXT>/.exec(text);
  if (xml) return xml[1].trim();
  try {
    const json = JSON.parse(text) as Record<string, unknown>;
    const err = json.error as Record<string, unknown> | string | undefined;
    const candidate =
      (typeof err === "object" && err && typeof err.message === "string" && err.message) ||
      (typeof err === "string" && err) ||
      (typeof json.message === "string" && json.message) ||
      (Array.isArray(json.errorMessages) && json.errorMessages.join("; ")) ||
      "";
    return String(candidate).slice(0, 240);
  } catch {
    return "";
  }
}

/**
 * Request to a vendor API, returning the response body as text. Follows no
 * redirects, retries on throttling and transient errors (honouring
 * Retry-After), and never puts request headers or the URL's query string
 * into an error message.
 */
export async function httpText(rawUrl: string, options: Options): Promise<string> {
  const { label, allowHosts, method = "GET", headers = {}, body, form, timeoutMs = 30_000 } = options;
  const retries = options.retries ?? 3;
  const url = assertSafeUrl(rawUrl, allowHosts, label);
  const contentType =
    form !== undefined ? "application/x-www-form-urlencoded" : body !== undefined ? "application/json" : null;
  const payload = form !== undefined ? new URLSearchParams(form).toString() : body !== undefined ? JSON.stringify(body) : undefined;

  for (let attempt = 0; ; attempt++) {
    let response: Response;
    try {
      response = await fetch(url, {
        method,
        headers: {
          Accept: options.accept ?? "application/json",
          ...(contentType ? { "Content-Type": contentType } : {}),
          ...headers,
        },
        body: payload,
        redirect: "error",
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      if (attempt < retries) {
        await sleep(1000 * 2 ** attempt);
        continue;
      }
      const reason = error instanceof Error ? error.name : "network error";
      throw new ConnectorError(`${label}: could not reach ${url.hostname} (${reason}).`);
    }

    if ([429, 502, 503, 504].includes(response.status) && attempt < retries) {
      const retryAfter = Number(response.headers.get("retry-after"));
      const wait = Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : 2 ** attempt;
      await sleep(Math.min(wait, 60) * 1000);
      continue;
    }
    if (response.status === 409 && options.conflictMeansThrottled) {
      const toWait = Number(response.headers.get("x-ratelimit-towait-sec"));
      // A long wait means the hourly allowance is spent: give up and let the next scheduled sync retry.
      if (Number.isFinite(toWait) && toWait > 90) {
        throw new ConnectorError(`${label}: API rate limit reached; it asks to wait ${Math.ceil(toWait / 60)} minutes.`, 409);
      }
      if (attempt < retries) {
        await sleep((Number.isFinite(toWait) && toWait > 0 ? toWait : 15) * 1000);
        continue;
      }
    }

    const text = await response.text();
    if (!response.ok) {
      const detail = vendorMessage(text);
      throw new ConnectorError(
        `${label} returned HTTP ${response.status}${detail ? `: ${detail}` : ""}`,
        response.status,
      );
    }
    return text;
  }
}

/** JSON request to a vendor API. Same safeguards as httpText. */
export async function httpJson<T>(rawUrl: string, options: Options): Promise<T> {
  const text = await httpText(rawUrl, options);
  if (!text) return undefined as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new ConnectorError(`${options.label} returned a response that was not JSON.`);
  }
}
