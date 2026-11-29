export type Severity = 0 | 1 | 2 | 3 | 4;

export const SEVERITIES: Severity[] = [4, 3, 2, 1, 0];

export const SEVERITY_LABEL: Record<Severity, string> = {
  4: "Critical",
  3: "High",
  2: "Medium",
  1: "Low",
  0: "Info",
};

export const SEVERITY_KEY: Record<Severity, "critical" | "high" | "medium" | "low" | "info"> = {
  4: "critical",
  3: "high",
  2: "medium",
  1: "low",
  0: "info",
};

export function toSeverity(n: number): Severity {
  if (n >= 4) return 4;
  if (n <= 0) return 0;
  return Math.round(n) as Severity;
}

/** Map a vendor severity word to the 0–4 scale. Unknown words become Info. */
export function severityFromWord(word: string | null | undefined): Severity {
  switch ((word ?? "").toLowerCase()) {
    case "critical":
    case "emergency":
      return 4;
    case "high":
      return 3;
    case "medium":
    case "warning":
      return 2;
    case "low":
      return 1;
    default:
      return 0;
  }
}
