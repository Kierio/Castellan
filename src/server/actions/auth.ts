"use server";

import { cookies } from "next/headers";
import { z } from "zod";
import { DEV_ROLE_COOKIE, SESSION_COOKIE } from "@/lib/auth-constants";
import { audit } from "@/server/audit";
import { destroySession } from "@/server/auth/session";
import { getEnv } from "@/server/env";
import { UserError, userAction } from "./safe";

export const signOut = userAction("auth.sign_out", z.object({}), async (_input, user) => {
  const jar = await cookies();
  const token = jar.get(SESSION_COOKIE)?.value;
  if (token) destroySession(token);
  jar.delete(SESSION_COOKIE);
  audit(user.email, "auth.sign_out");
  return { redirectTo: "/auth/signed-out" };
});

/** Development only: flip the stub user between Admin and Viewer. */
export const setDevRole = userAction(
  "auth.dev_role",
  z.object({ role: z.enum(["Admin", "Viewer"]) }),
  async ({ role }) => {
    if (getEnv().authMode !== "dev") throw new UserError("Only available in development.");
    (await cookies()).set(DEV_ROLE_COOKIE, role, { httpOnly: true, sameSite: "lax", path: "/" });
    return { message: `Now acting as ${role}.` };
  },
);
