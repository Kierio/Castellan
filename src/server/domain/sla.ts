import { DAY_MS } from "@/lib/format";

/** Days allowed to remediate, counted from when the finding was first seen. */
export type SlaPolicy = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  /** Applied to any vulnerability on the CISA KEV list, whatever its severity. */
  kev: number;
};

export const DEFAULT_SLA: SlaPolicy = { critical: 7, high: 14, medium: 30, low: 90, kev: 7 };

export const DUE_SOON_DAYS = 3;

export function slaDays(severity: number, kev: boolean, policy: SlaPolicy): number | null {
  const bySeverity =
    severity >= 4
      ? policy.critical
      : severity === 3
        ? policy.high
        : severity === 2
          ? policy.medium
          : severity === 1
            ? policy.low
            : null;
  if (kev) return bySeverity == null ? policy.kev : Math.min(policy.kev, bySeverity);
  return bySeverity;
}

export function slaDueAt(
  firstSeen: Date,
  severity: number,
  kev: boolean,
  policy: SlaPolicy,
): Date | null {
  const days = slaDays(severity, kev, policy);
  return days == null ? null : new Date(firstSeen.getTime() + days * DAY_MS);
}

export type SlaState = "breached" | "due_soon" | "on_track" | "none";

export function slaState(dueAt: Date | null, now: Date = new Date()): SlaState {
  if (!dueAt) return "none";
  const remaining = dueAt.getTime() - now.getTime();
  if (remaining < 0) return "breached";
  if (remaining <= DUE_SOON_DAYS * DAY_MS) return "due_soon";
  return "on_track";
}
