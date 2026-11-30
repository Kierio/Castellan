import { Badge, type Tone } from "@/components/ui";
import {
  CONTROL_STATUS_LABEL,
  MEASURE_STATE_LABEL,
  measureState,
  type ControlStatus,
  type MeasureState,
} from "@/server/domain/compliance";

export const STATUS_TONE: Record<ControlStatus, Tone> = {
  not_started: "neutral",
  partial: "warning",
  implemented: "good",
  not_applicable: "neutral",
};

export function ControlStatusBadge({ status }: { status: ControlStatus }) {
  return (
    <Badge tone={STATUS_TONE[status]} dot={status !== "not_applicable"}>
      {CONTROL_STATUS_LABEL[status]}
    </Badge>
  );
}

const MEASURE_TONE: Record<MeasureState, Tone> = { met: "good", not_met: "warning", no_data: "neutral" };

/** How a control's linked live measure reads right now. */
export function MeasureBadge({ met, prefix = "Measure" }: { met: boolean | null | undefined; prefix?: string }) {
  const state = measureState(met);
  return (
    <Badge tone={MEASURE_TONE[state]} dot={state !== "no_data"}>
      {prefix ? `${prefix}: ${MEASURE_STATE_LABEL[state].toLowerCase()}` : MEASURE_STATE_LABEL[state]}
    </Badge>
  );
}

/** Shown when a control is recorded as in place but its measure is not met. */
export function DriftBadge() {
  return <Badge tone="serious">Status in doubt</Badge>;
}
