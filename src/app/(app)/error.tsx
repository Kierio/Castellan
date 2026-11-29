"use client";

import { buttonClass } from "@/components/ui";

export default function AppError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  const forbidden = error.name === "ForbiddenError" || /read-only access/i.test(error.message);
  return (
    <div className="mx-auto max-w-md py-16 text-center">
      <h1 className="text-lg font-semibold">
        {forbidden ? "This area is for Admins" : "Something went wrong"}
      </h1>
      <p className="mt-2 text-sm text-ink-2">
        {forbidden
          ? "Your role is read-only. Ask the Security Analyst if you need more access."
          : "The page could not be loaded. Nothing was changed."}
      </p>
      {error.digest && <p className="mt-2 font-mono text-xs text-muted">Reference: {error.digest}</p>}
      {!forbidden && (
        <button type="button" onClick={reset} className={`${buttonClass("secondary")} mt-5`}>
          Try again
        </button>
      )}
    </div>
  );
}
