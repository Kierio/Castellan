"use client";

import { useActionState } from "react";
import { useFormStatus } from "react-dom";
import { cn } from "@/lib/cn";
import type { FormAction } from "@/lib/action-state";
import { buttonClass, type ButtonVariant } from "./ui";

/**
 * Form bound to a server action. Shows the action's message and field errors
 * underneath. Authorisation happens in the action itself, never here.
 */
export function ActionForm({
  action,
  children,
  className,
  quiet = false,
}: {
  action: FormAction;
  children: React.ReactNode;
  className?: string;
  /** Hide the success message (errors always show). For one-click buttons. */
  quiet?: boolean;
}) {
  const [state, formAction] = useActionState(action, null);
  const showMessage = state?.message && !(quiet && state.ok);
  return (
    <form action={formAction} className={className}>
      {children}
      {showMessage && (
        <p
          role="status"
          className={cn(
            "mt-2 w-full basis-full rounded-md px-2.5 py-1.5 text-xs",
            state.ok ? "bg-good-wash" : "bg-critical-wash",
          )}
        >
          {state.message}
          {state.errors &&
            Object.entries(state.errors).map(([field, messages]) => (
              <span key={field} className="block">
                {field}: {messages.join(", ")}
              </span>
            ))}
        </p>
      )}
    </form>
  );
}

export function SubmitButton({
  children,
  variant = "primary",
  size = "md",
  confirm,
  name,
  value,
}: {
  children: React.ReactNode;
  variant?: ButtonVariant;
  size?: "sm" | "md";
  /** Ask before submitting, for actions that are hard to undo. */
  confirm?: string;
  name?: string;
  value?: string;
}) {
  const { pending } = useFormStatus();
  return (
    <button
      type="submit"
      name={name}
      value={value}
      disabled={pending}
      className={buttonClass(variant, size)}
      onClick={(event) => {
        if (confirm && !window.confirm(confirm)) event.preventDefault();
      }}
    >
      {pending ? "Working…" : children}
    </button>
  );
}
