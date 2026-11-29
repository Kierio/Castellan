const dateFmt = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
});
const dateTimeFmt = new Intl.DateTimeFormat("en-GB", {
  day: "numeric",
  month: "short",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});
const shortFmt = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" });
const compactFmt = new Intl.NumberFormat("en-GB", {
  notation: "compact",
  maximumFractionDigits: 1,
});
const numberFmt = new Intl.NumberFormat("en-GB");

type DateLike = Date | number | null | undefined;

const toDate = (d: DateLike) => (d == null ? null : d instanceof Date ? d : new Date(d));

export function formatDate(d: DateLike): string {
  const v = toDate(d);
  return v ? dateFmt.format(v) : "–";
}

export function formatDateTime(d: DateLike): string {
  const v = toDate(d);
  return v ? dateTimeFmt.format(v) : "–";
}

export function formatShortDate(d: DateLike): string {
  const v = toDate(d);
  return v ? shortFmt.format(v) : "–";
}

/** "3 days ago", "in 2 days", "today". Day precision is enough for this app. */
export function relativeDays(d: DateLike, now: Date = new Date()): string {
  const v = toDate(d);
  if (!v) return "–";
  const days = Math.round((startOfDay(v).getTime() - startOfDay(now).getTime()) / DAY_MS);
  if (days === 0) return "today";
  if (days === 1) return "tomorrow";
  if (days === -1) return "yesterday";
  return days > 0 ? `in ${days} days` : `${-days} days ago`;
}

export function relativeTime(d: DateLike, now: Date = new Date()): string {
  const v = toDate(d);
  if (!v) return "never";
  const mins = Math.round((now.getTime() - v.getTime()) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  if (hours < 24) return `${hours} h ago`;
  return relativeDays(v, now);
}

export function formatNumber(n: number): string {
  return n >= 10000 ? compactFmt.format(n) : numberFmt.format(n);
}

export function formatPercent(n: number, digits = 0): string {
  return `${n.toFixed(digits)}%`;
}

export const DAY_MS = 86_400_000;

export function startOfDay(d: Date): Date {
  return new Date(d.getFullYear(), d.getMonth(), d.getDate());
}

/** Local calendar day as YYYY-MM-DD. */
export function dayKey(d: Date): string {
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${d.getFullYear()}-${m}-${day}`;
}

/** Value for an <input type="date">. */
export function dateInputValue(d: DateLike): string {
  const v = toDate(d);
  return v ? dayKey(v) : "";
}

export function titleCase(s: string): string {
  return s.replace(/_/g, " ").replace(/^\w/, (c) => c.toUpperCase());
}
