import { dayKey } from "@/lib/format";

export type Cadence = "daily" | "weekly" | "monthly" | "quarterly" | "annual";

export const CADENCES: Cadence[] = ["daily", "weekly", "monthly", "quarterly", "annual"];

export const CADENCE_LABEL: Record<Cadence, string> = {
  daily: "Daily",
  weekly: "Weekly",
  monthly: "Monthly",
  quarterly: "Quarterly",
  annual: "Annual",
};

const endOfDay = (y: number, m: number, d: number) => new Date(y, m, d, 23, 59, 59, 999);

/** ISO-8601 week number and the year it belongs to. */
export function isoWeek(date: Date): { year: number; week: number } {
  const t = new Date(Date.UTC(date.getFullYear(), date.getMonth(), date.getDate()));
  const dayNum = t.getUTCDay() || 7;
  t.setUTCDate(t.getUTCDate() + 4 - dayNum);
  const yearStart = Date.UTC(t.getUTCFullYear(), 0, 1);
  const week = Math.ceil(((t.getTime() - yearStart) / 86_400_000 + 1) / 7);
  return { year: t.getUTCFullYear(), week };
}

/**
 * The period a task falls in on a given day, and when it is due.
 * Daily tasks run on working days only, so weekends return null.
 * Weekly tasks follow the ISO week and are due at the end of Sunday.
 */
export function periodFor(cadence: Cadence, now: Date): { key: string; dueAt: Date } | null {
  const y = now.getFullYear();
  const m = now.getMonth();
  const d = now.getDate();
  switch (cadence) {
    case "daily": {
      const dow = now.getDay();
      if (dow === 0 || dow === 6) return null;
      return { key: dayKey(now), dueAt: endOfDay(y, m, d) };
    }
    case "weekly": {
      const { year, week } = isoWeek(now);
      const dow = now.getDay() || 7; // Monday = 1 … Sunday = 7
      return {
        key: `${year}-W${String(week).padStart(2, "0")}`,
        dueAt: endOfDay(y, m, d - dow + 7),
      };
    }
    case "monthly":
      return {
        key: `${y}-${String(m + 1).padStart(2, "0")}`,
        dueAt: endOfDay(y, m + 1, 0),
      };
    case "quarterly": {
      const q = Math.floor(m / 3);
      return { key: `${y}-Q${q + 1}`, dueAt: endOfDay(y, q * 3 + 3, 0) };
    }
    case "annual":
      return { key: String(y), dueAt: endOfDay(y, 11, 31) };
  }
}
