import "server-only";
import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { z } from "zod";
import type { ActionState } from "@/lib/action-state";
import { audit } from "@/server/audit";
import { getSessionUser, type SessionUser } from "@/server/auth/session";

/** Throw this from a handler to show the message to the user as-is. */
export class UserError extends Error {}

type HandlerResult = { message?: string; redirectTo?: string } | void;

type Handler<S extends z.ZodType> = (
  input: z.infer<S>,
  user: SessionUser,
  formData: FormData,
) => Promise<HandlerResult> | HandlerResult;

function wrap<S extends z.ZodType>(
  name: string,
  adminOnly: boolean,
  schema: S,
  handler: Handler<S>,
) {
  return async (_prev: ActionState, formData: FormData): Promise<ActionState> => {
    const user = await getSessionUser();
    if (!user) return { ok: false, message: "Your session has expired. Sign in again." };
    if (adminOnly && user.role !== "Admin") {
      audit(user.email, "action.denied", name);
      return { ok: false, message: "You have read-only access." };
    }

    const parsed = schema.safeParse(Object.fromEntries(formData));
    if (!parsed.success) {
      return {
        ok: false,
        message: "Check the form and try again.",
        errors: z.flattenError(parsed.error).fieldErrors as Record<string, string[]>,
      };
    }

    let result: HandlerResult;
    try {
      result = await handler(parsed.data, user, formData);
    } catch (error) {
      if (error instanceof UserError) return { ok: false, message: error.message };
      console.error(`action ${name} failed:`, error instanceof Error ? error.message : error);
      return { ok: false, message: "That did not work. Nothing was changed." };
    }
    // Every page is rendered per request, so refresh whatever is on screen.
    revalidatePath("/", "layout");
    if (result?.redirectTo) redirect(result.redirectTo);
    return { ok: true, message: result?.message ?? "Saved." };
  };
}

/** Server action that changes data. Requires the Admin role. */
export function adminAction<S extends z.ZodType>(name: string, schema: S, handler: Handler<S>) {
  return wrap(name, true, schema, handler);
}

/** Server action available to any signed-in user (sign-out and the like). */
export function userAction<S extends z.ZodType>(name: string, schema: S, handler: Handler<S>) {
  return wrap(name, false, schema, handler);
}

// ── Shared form field parsers ──────────────────────────────────────────

export const f = {
  id: z.coerce.number().int().positive(),
  text: (max = 200) => z.string().trim().min(1, "Required").max(max),
  optionalText: (max = 4000) =>
    z
      .string()
      .trim()
      .max(max)
      .optional()
      .transform((v) => (v ? v : null)),
  /** yyyy-mm-dd from <input type="date">, as a local-midnight Date. */
  date: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/, "Use a valid date")
    .transform((v) => {
      const [y, m, d] = v.split("-").map(Number);
      return new Date(y, m - 1, d);
    }),
  optionalDate: z
    .string()
    .optional()
    .transform((v) => {
      if (!v || !/^\d{4}-\d{2}-\d{2}$/.test(v)) return null;
      const [y, m, d] = v.split("-").map(Number);
      return new Date(y, m - 1, d);
    }),
  score: z.coerce.number().int().min(1).max(5),
};
