export type SearchParams = Promise<Record<string, string | string[] | undefined>>;

/** First value of a query-string parameter, trimmed, or undefined. */
export function one(value: string | string[] | undefined): string | undefined {
  const v = Array.isArray(value) ? value[0] : value;
  return v && v.trim() !== "" ? v.trim() : undefined;
}

export function pageNumber(value: string | string[] | undefined): number {
  const n = Number(one(value));
  return Number.isInteger(n) && n > 0 ? n : 1;
}

/** Build a URL keeping current filters, with some parameters changed or removed. */
export function withParams(
  path: string,
  current: Record<string, string | string[] | undefined>,
  changes: Record<string, string | number | undefined>,
): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(current)) {
    const v = one(value);
    if (v) params.set(key, v);
  }
  for (const [key, value] of Object.entries(changes)) {
    if (value === undefined || value === "") params.delete(key);
    else params.set(key, String(value));
  }
  const query = params.toString();
  return query ? `${path}?${query}` : path;
}
