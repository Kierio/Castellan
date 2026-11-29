import { ActionForm, SubmitButton } from "@/components/action-form";
import { Field, inputClass, textareaClass } from "@/components/ui";
import { dateInputValue } from "@/lib/format";
import { saveRisk } from "@/server/actions/risks";
import type { RiskRow } from "@/server/db/schema";
import { IMPACT_LABELS, LIKELIHOOD_LABELS, RISK_CATEGORIES } from "@/server/domain/risk";

function ScoreSelect({ name, labels, value }: { name: string; labels: string[]; value: number }) {
  return (
    <select name={name} defaultValue={value} className={inputClass}>
      {labels.map((label, i) => (
        <option key={label} value={i + 1}>
          {i + 1} · {label}
        </option>
      ))}
    </select>
  );
}

export function RiskForm({ risk }: { risk?: RiskRow }) {
  return (
    <ActionForm action={saveRisk} className="space-y-5">
      {risk && <input type="hidden" name="id" value={risk.id} />}

      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Risk" className="md:col-span-2">
          <input name="title" required maxLength={160} defaultValue={risk?.title} className={inputClass}
            placeholder="What could happen, in one line" />
        </Field>
        <Field label="Description" className="md:col-span-2">
          <textarea name="description" rows={3} defaultValue={risk?.description ?? ""} className={textareaClass}
            placeholder="Cause, event and consequence" />
        </Field>
        <Field label="Category">
          <select name="category" defaultValue={risk?.category ?? RISK_CATEGORIES[0]} className={inputClass}>
            {RISK_CATEGORIES.map((c) => (
              <option key={c}>{c}</option>
            ))}
          </select>
        </Field>
        <Field label="Owner">
          <input name="owner" required maxLength={120} defaultValue={risk?.owner} className={inputClass}
            placeholder="Who is accountable" />
        </Field>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <fieldset className="rounded-lg border border-line p-4">
          <legend className="px-1 text-xs font-medium text-ink-2">Inherent risk (before controls)</legend>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Likelihood">
              <ScoreSelect name="likelihood" labels={LIKELIHOOD_LABELS} value={risk?.likelihood ?? 3} />
            </Field>
            <Field label="Impact">
              <ScoreSelect name="impact" labels={IMPACT_LABELS} value={risk?.impact ?? 3} />
            </Field>
          </div>
        </fieldset>
        <fieldset className="rounded-lg border border-line p-4">
          <legend className="px-1 text-xs font-medium text-ink-2">Residual risk (with controls)</legend>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Likelihood">
              <ScoreSelect name="residualLikelihood" labels={LIKELIHOOD_LABELS} value={risk?.residualLikelihood ?? 2} />
            </Field>
            <Field label="Impact">
              <ScoreSelect name="residualImpact" labels={IMPACT_LABELS} value={risk?.residualImpact ?? 3} />
            </Field>
          </div>
        </fieldset>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <Field label="Treatment">
          <select name="treatment" defaultValue={risk?.treatment ?? "mitigate"} className={inputClass}>
            <option value="mitigate">Mitigate</option>
            <option value="accept">Accept</option>
            <option value="transfer">Transfer</option>
            <option value="avoid">Avoid</option>
          </select>
        </Field>
        <Field label="Status">
          <select name="status" defaultValue={risk?.status ?? "open"} className={inputClass}>
            <option value="open">Open</option>
            <option value="treating">Treating</option>
            <option value="accepted">Accepted</option>
            <option value="closed">Closed</option>
          </select>
        </Field>
        <Field label="Next review">
          <input type="date" name="reviewAt" defaultValue={dateInputValue(risk?.reviewAt)} className={inputClass} />
        </Field>
        <Field label="Treatment plan" className="md:col-span-3">
          <textarea name="treatmentPlan" rows={3} defaultValue={risk?.treatmentPlan ?? ""} className={textareaClass}
            placeholder="Controls in place and actions planned" />
        </Field>
      </div>

      <SubmitButton>{risk ? "Save changes" : "Add risk"}</SubmitButton>
    </ActionForm>
  );
}
