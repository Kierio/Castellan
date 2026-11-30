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

/** How a linked live measure currently reads. */
export type MeasureState = "met" | "not_met" | "no_data";

export const MEASURE_STATE_LABEL: Record<MeasureState, string> = {
  met: "Met",
  not_met: "Not met",
  no_data: "No data",
};

export function measureState(met: boolean | null | undefined): MeasureState {
  return met === true ? "met" : met === false ? "not_met" : "no_data";
}

/**
 * Drift: the control is recorded as in place, but the measure that evidences
 * it says otherwise. No data is not drift; there is nothing to contradict.
 */
export function isDrifting(status: ControlStatus, met: boolean | null | undefined): boolean {
  return status === "implemented" && met === false;
}

/** Statuses from weakest to strongest, for showing the weakest in a group. */
const WEAKNESS: ControlStatus[] = ["not_started", "partial", "implemented", "not_applicable"];

export function weakestStatus(statuses: ControlStatus[]): ControlStatus | null {
  for (const status of WEAKNESS) if (statuses.includes(status)) return status;
  return null;
}
