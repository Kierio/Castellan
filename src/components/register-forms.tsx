import { ActionForm, SubmitButton } from "@/components/action-form";
import { Field, inputClass, textareaClass } from "@/components/ui";
import { dateInputValue, titleCase } from "@/lib/format";
import { saveExpiryWatch, savePolicy, saveSupplier } from "@/server/actions/registers";
import type { ExpiryWatchRow, PolicyDocRow, SupplierRow } from "@/server/db/schema";
import {
  EXPIRY_KIND_LABEL,
  EXPIRY_KINDS,
  POLICY_STATUS_LABEL,
  POLICY_STATUSES,
  SUPPLIER_CRITICALITIES,
} from "@/server/domain/registers";

export function SupplierForm({ supplier }: { supplier?: SupplierRow }) {
  return (
    <ActionForm action={saveSupplier} className="space-y-5">
      {supplier && <input type="hidden" name="id" value={supplier.id} />}
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Supplier">
          <input name="name" required maxLength={160} defaultValue={supplier?.name} className={inputClass}
            placeholder="Company name" />
        </Field>
        <Field label="What they provide">
          <input name="service" required maxLength={200} defaultValue={supplier?.service} className={inputClass}
            placeholder="Payroll, managed firewall, cloud backup" />
        </Field>
        <Field label="Criticality" hint="How badly would losing them, or a breach at their end, hurt?">
          <select name="criticality" defaultValue={supplier?.criticality ?? "medium"} className={inputClass}>
            {SUPPLIER_CRITICALITIES.map((c) => (
              <option key={c} value={c}>
                {titleCase(c)}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Owner" hint="Who manages the relationship">
          <input name="owner" required maxLength={120} defaultValue={supplier?.owner} className={inputClass} />
        </Field>
        <Field label="Data or access they have" className="md:col-span-2">
          <textarea name="dataShared" rows={2} maxLength={1000} defaultValue={supplier?.dataShared ?? ""}
            className={textareaClass} placeholder="Staff personal data, admin access to the firewall, none" />
        </Field>
        <Field label="Assurance held" hint="Certificates or reports you have seen, with their dates">
          <input name="assurance" maxLength={500} defaultValue={supplier?.assurance ?? ""} className={inputClass}
            placeholder="ISO 27001 (to March 2027), Cyber Essentials Plus" />
        </Field>
        <Field label="Contact">
          <input name="contact" maxLength={200} defaultValue={supplier?.contact ?? ""} className={inputClass}
            placeholder="Name and how to reach them" />
        </Field>
        <Field label="Contract ends">
          <input type="date" name="contractEnd" defaultValue={dateInputValue(supplier?.contractEnd)} className={inputClass} />
        </Field>
        <Field label="Next review" hint="“Mark reviewed” on the list sets this a year ahead">
          <input type="date" name="nextReviewAt" defaultValue={dateInputValue(supplier?.nextReviewAt)} className={inputClass} />
        </Field>
        <Field label="Status">
          <select name="status" defaultValue={supplier?.status ?? "active"} className={inputClass}>
            <option value="active">Active</option>
            <option value="ended">Ended</option>
          </select>
        </Field>
        <Field label="Notes" className="md:col-span-2">
          <textarea name="notes" rows={3} maxLength={2000} defaultValue={supplier?.notes ?? ""} className={textareaClass} />
        </Field>
      </div>
      <SubmitButton>{supplier ? "Save changes" : "Add supplier"}</SubmitButton>
    </ActionForm>
  );
}

export function PolicyForm({ policy }: { policy?: PolicyDocRow }) {
  return (
    <ActionForm action={savePolicy} className="space-y-5">
      {policy && <input type="hidden" name="id" value={policy.id} />}
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Policy" className="md:col-span-2">
          <input name="title" required maxLength={200} defaultValue={policy?.title} className={inputClass}
            placeholder="Acceptable Use Policy" />
        </Field>
        <Field label="Owner" hint="Who is accountable for keeping it current">
          <input name="owner" required maxLength={120} defaultValue={policy?.owner} className={inputClass} />
        </Field>
        <Field label="Version">
          <input name="version" maxLength={40} defaultValue={policy?.version ?? ""} className={inputClass} placeholder="1.2" />
        </Field>
        <Field label="Status">
          <select name="status" defaultValue={policy?.status ?? "draft"} className={inputClass}>
            {POLICY_STATUSES.map((s) => (
              <option key={s} value={s}>
                {POLICY_STATUS_LABEL[s]}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Approved on" hint="Left empty, an approved policy is dated today">
          <input type="date" name="approvedAt" defaultValue={dateInputValue(policy?.approvedAt)} className={inputClass} />
        </Field>
        <Field label="Next review">
          <input type="date" name="nextReviewAt" defaultValue={dateInputValue(policy?.nextReviewAt)} className={inputClass} />
        </Field>
        <Field label="Where it lives" hint="An https link, or a path people will recognise">
          <input name="link" maxLength={500} defaultValue={policy?.link ?? ""} className={inputClass}
            placeholder="https://… or S:\Policies\Acceptable Use.docx" />
        </Field>
        <Field label="Notes" className="md:col-span-2">
          <textarea name="notes" rows={3} maxLength={2000} defaultValue={policy?.notes ?? ""} className={textareaClass} />
        </Field>
      </div>
      <SubmitButton>{policy ? "Save changes" : "Add policy"}</SubmitButton>
    </ActionForm>
  );
}

export function ExpiryForm({ item }: { item?: ExpiryWatchRow }) {
  return (
    <ActionForm action={saveExpiryWatch} className="space-y-5">
      {item && <input type="hidden" name="id" value={item.id} />}
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="What expires" className="md:col-span-2">
          <input name="name" required maxLength={160} defaultValue={item?.name} className={inputClass}
            placeholder="Intranet certificate, company domain, backup software licence" />
        </Field>
        <Field label="Type">
          <select name="kind" defaultValue={item?.kind ?? "certificate"} className={inputClass}>
            {EXPIRY_KINDS.map((k) => (
              <option key={k} value={k}>
                {EXPIRY_KIND_LABEL[k]}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Owner" hint="Who renews it">
          <input name="owner" maxLength={120} defaultValue={item?.owner ?? ""} className={inputClass} />
        </Field>
      </div>

      <fieldset className="rounded-lg border border-line p-4">
        <legend className="px-1 text-xs font-medium text-ink-2">Expiry date</legend>
        <div className="grid gap-4 md:grid-cols-2">
          <Field label="Expires on" hint="Type the date for a domain, a licence, or a certificate the server cannot reach">
            <input type="date" name="expiresAt" defaultValue={item?.autoCheck ? "" : dateInputValue(item?.expiresAt)}
              className={inputClass} />
          </Field>
          <div />
          <Field label="Host" hint="Host name or IP address only, without https:// or a path">
            <input name="host" maxLength={253} defaultValue={item?.host ?? ""} className={inputClass}
              placeholder="intranet.example.co.uk" autoCapitalize="none" spellCheck={false} />
          </Field>
          <Field label="Port" hint="443 unless the service uses another">
            <input name="port" inputMode="numeric" maxLength={5} defaultValue={item?.port ?? ""} className={inputClass}
              placeholder="443" />
          </Field>
          <label className="flex items-start gap-2 text-sm md:col-span-2">
            <input type="checkbox" name="autoCheck" defaultChecked={item?.autoCheck ?? false} className="mt-0.5" />
            <span>
              Read the date from the certificate (TLS certificates only)
              <span className="block text-xs text-ink-2">
                The server connects to the host once a day, reads the certificate it presents and closes the connection.
                It sends no request. The typed date is ignored while this is on.
              </span>
            </span>
          </label>
        </div>
      </fieldset>

      <Field label="Notes">
        <textarea name="notes" rows={3} maxLength={1000} defaultValue={item?.notes ?? ""} className={textareaClass}
          placeholder="Where to renew it, who has the account" />
      </Field>
      <SubmitButton>{item ? "Save changes" : "Add item"}</SubmitButton>
    </ActionForm>
  );
}
