"use client";

import { useActionState } from "react";
import { useFormStatus } from "react-dom";
import { cn } from "@/lib/cn";
import type { FormAction } from "@/lib/action-state";
import { buttonClass, inputClass } from "./ui";

function ApplyButton() {
  const { pending } = useFormStatus();
  return (
    <button type="submit" disabled={pending} className={buttonClass("secondary")}>
      {pending ? "Working…" : "Apply to selected"}
    </button>
  );
}

/**
 * Wraps the alert table in one form so several alerts can be triaged at once.
 * The rows carry ordinary checkboxes named `ids`, so the form submits without
 * any script; "select all" is a convenience on top. Authorisation happens in
 * the action itself, never here.
 */
export function AlertBulkForm({ action, children }: { action: FormAction; children: React.ReactNode }) {
  const [state, formAction] = useActionState(action, null);
  return (
    <form action={formAction}>
      <div className="no-print flex flex-wrap items-end gap-3 border-b border-line px-4 py-3">
        <label className="flex h-9 items-center gap-2 text-sm">
          <input
            type="checkbox"
            onChange={(event) => {
              const { form, checked } = event.currentTarget;
              for (const box of form?.querySelectorAll<HTMLInputElement>('input[type="checkbox"][name="ids"]') ?? []) {
                box.checked = checked;
              }
            }}
          />
          Select all on this page
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-ink-2">With the selected alerts</span>
          <select name="outcome" defaultValue="benign" className={cn(inputClass, "w-60")}>
            <option value="benign">Close as benign (expected activity)</option>
            <option value="false_positive">Close as false positive</option>
            <option value="true_positive">Close as true positive</option>
            <option value="investigating">Mark as investigating</option>
          </select>
        </label>
        <label className="block min-w-48 flex-1">
          <span className="mb-1 block text-xs font-medium text-ink-2">Note (optional)</span>
          <input name="notes" maxLength={1000} placeholder="Added to each alert's notes" className={inputClass} />
        </label>
        <ApplyButton />
        {state?.message && (
          <p
            role="status"
            className={cn("w-full basis-full rounded-md px-2.5 py-1.5 text-xs", state.ok ? "bg-good-wash" : "bg-critical-wash")}
          >
            {state.message}
          </p>
        )}
      </div>
      {children}
    </form>
  );
}
