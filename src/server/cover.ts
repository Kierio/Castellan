import "server-only";
import { getSetting } from "@/server/settings";

// Cover mode: the analyst is away and a named deputy is watching. While it
// is active, Teams notifications are addressed to the deputy (and copied to
// a second webhook if one is configured), and the /cover page tells them
// what to look at and who to call.

export type CoverSettings = {
  enabled: boolean;
  /** Who is covering, as people know them. */
  deputy: string;
  /** First and last day of cover, YYYY-MM-DD. Null means open-ended. */
  from: string | null;
  until: string | null;
  /** What the deputy should do and who to escalate to. Shown on /cover and in notifications. */
  guidance: string;
};

export const DEFAULT_COVER: CoverSettings = { enabled: false, deputy: "", from: null, until: null, guidance: "" };

export function getCover(): CoverSettings {
  return { ...DEFAULT_COVER, ...getSetting<Partial<CoverSettings>>("cover", {}) };
}

const dayStart = (day: string) => {
  const [y, m, d] = day.split("-").map(Number);
  return new Date(y, m - 1, d).getTime();
};

/** Pure: is cover in force at `now`? It switches itself off after the last day. */
export function coverActive(cover: CoverSettings, now: Date): boolean {
  if (!cover.enabled || !cover.deputy.trim()) return false;
  const t = now.getTime();
  if (cover.from && t < dayStart(cover.from)) return false;
  if (cover.until && t >= dayStart(cover.until) + 86_400_000) return false;
  return true;
}
