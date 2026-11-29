export const CONTROL_STATUSES = ["not_started", "partial", "implemented", "not_applicable"] as const;
export type ControlStatus = (typeof CONTROL_STATUSES)[number];

export const CONTROL_STATUS_LABEL: Record<ControlStatus, string> = {
  not_started: "Not started",
  partial: "Partly in place",
  implemented: "In place",
  not_applicable: "Not applicable",
};

export type ComplianceCounts = Record<ControlStatus, number>;

/**
 * Progress as a percentage of applicable controls, counting a partly
 * implemented control as half. Returns null when nothing is applicable.
 */
export function compliancePercent(counts: ComplianceCounts): number | null {
  const applicable = counts.not_started + counts.partial + counts.implemented;
  if (applicable === 0) return null;
  return Math.round(((counts.implemented + counts.partial * 0.5) / applicable) * 100);
}

export function emptyCounts(): ComplianceCounts {
  return { not_started: 0, partial: 0, implemented: 0, not_applicable: 0 };
}
