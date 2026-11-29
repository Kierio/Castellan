import "server-only";
import { createHash, randomBytes } from "node:crypto";
import { eq, lt } from "drizzle-orm";
import { cookies } from "next/headers";
import { cache } from "react";
import {
  DEV_ROLE_COOKIE,
  SESSION_COOKIE,
  SESSION_HOURS,
} from "@/lib/auth-constants";
import { getDb } from "@/server/db/client";
import { authFlows, sessions, type Role } from "@/server/db/schema";
import { getEnv } from "@/server/env";

export type SessionUser = {
  id: string;
  name: string;
  email: string;
  role: Role;
  isDev: boolean;
};

const hashToken = (token: string) => createHash("sha256").update(token).digest("hex");

/** The signed-in user for this request, or null. Cached per request. */
export const getSessionUser = cache(async (): Promise<SessionUser | null> => {
  // Reading cookies first marks the page as per-request, so nothing below
  // ever runs during `next build`.
  const jar = await cookies();
  const env = getEnv();

  if (env.authMode === "dev") {
    const override = jar.get(DEV_ROLE_COOKIE)?.value;
    const role: Role =
      override === "Viewer" || override === "Admin" ? override : env.DEV_ROLE;
    return {
      id: "dev",
      name: role === "Admin" ? "Dev Admin" : "Dev Viewer",
      email: "dev@localhost",
      role,
      isDev: true,
    };
  }

  const token = jar.get(SESSION_COOKIE)?.value;
  if (!token) return null;
  const row = getDb()
    .select()
    .from(sessions)
    .where(eq(sessions.id, hashToken(token)))
    .get();
  if (!row || row.expiresAt.getTime() <= Date.now()) return null;
  return { id: row.userId, name: row.name, email: row.email, role: row.role, isDev: false };
});

/** Create a session row and return the raw token for the cookie. */
export function createSession(user: Omit<SessionUser, "isDev">): {
  token: string;
  expiresAt: Date;
} {
  const token = randomBytes(32).toString("base64url");
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_HOURS * 3_600_000);
  getDb()
    .insert(sessions)
    .values({
      id: hashToken(token),
      userId: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      createdAt: now,
      expiresAt,
    })
    .run();
  return { token, expiresAt };
}

export function destroySession(token: string) {
  getDb().delete(sessions).where(eq(sessions.id, hashToken(token))).run();
}

/** Remove expired sessions and abandoned sign-in attempts. */
export function pruneAuthRows(now = new Date()) {
  const db = getDb();
  db.delete(sessions).where(lt(sessions.expiresAt, now)).run();
  db.delete(authFlows)
    .where(lt(authFlows.createdAt, new Date(now.getTime() - 15 * 60_000)))
    .run();
}
