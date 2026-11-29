import "server-only";
import { redirect } from "next/navigation";
import { audit } from "@/server/audit";
import { getSessionUser, type SessionUser } from "./session";

export class ForbiddenError extends Error {
  constructor() {
    super("You have read-only access.");
    this.name = "ForbiddenError";
  }
}

/**
 * Every page query, route handler and server action goes through one of
 * these two functions. tests/guards.test.ts fails the build if one does not.
 */
export async function requireUser(): Promise<SessionUser> {
  const user = await getSessionUser();
  if (!user) redirect("/auth/sign-in");
  return user;
}

export async function requireAdmin(what = "admin area"): Promise<SessionUser> {
  const user = await requireUser();
  if (user.role !== "Admin") {
    audit(user.email, "access.denied", what);
    throw new ForbiddenError();
  }
  return user;
}
