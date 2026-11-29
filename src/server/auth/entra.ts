import "server-only";
import { randomBytes } from "node:crypto";
import { eq } from "drizzle-orm";
import { getDb } from "@/server/db/client";
import { authFlows, type Role } from "@/server/db/schema";
import { getEnv } from "@/server/env";
import { getSignInClient, msalCrypto } from "./msal";
import { roleFromClaims } from "./roles";

const SCOPES = ["openid", "profile", "email"];
const FLOW_TTL_MS = 10 * 60_000;

const redirectUri = () => `${getEnv().APP_BASE_URL.replace(/\/$/, "")}/auth/callback`;

/** Start the authorisation-code + PKCE flow. Returns the Entra URL to visit. */
export async function beginSignIn(returnTo: string): Promise<{ url: string; state: string }> {
  const { verifier, challenge } = await msalCrypto.generatePkceCodes();
  const state = randomBytes(24).toString("base64url");
  const nonce = randomBytes(24).toString("base64url");

  getDb()
    .insert(authFlows)
    .values({ state, codeVerifier: verifier, nonce, returnTo, createdAt: new Date() })
    .run();

  const url = await getSignInClient().getAuthCodeUrl({
    scopes: SCOPES,
    redirectUri: redirectUri(),
    codeChallenge: challenge,
    codeChallengeMethod: "S256",
    state,
    nonce,
    responseMode: "query",
    prompt: "select_account",
  });
  return { url, state };
}

export type SignInResult = {
  userId: string;
  name: string;
  email: string;
  role: Role | null;
  returnTo: string;
};

/** Exchange the code, verify the ID token claims and map the app role. */
export async function completeSignIn(code: string, state: string): Promise<SignInResult> {
  const db = getDb();
  const flow = db.select().from(authFlows).where(eq(authFlows.state, state)).get();
  // One-time use: remove the flow whether or not the exchange succeeds.
  db.delete(authFlows).where(eq(authFlows.state, state)).run();
  if (!flow || Date.now() - flow.createdAt.getTime() > FLOW_TTL_MS) {
    throw new Error("Sign-in attempt expired or was not started here.");
  }

  const result = await getSignInClient().acquireTokenByCode(
    { code, scopes: SCOPES, redirectUri: redirectUri(), codeVerifier: flow.codeVerifier },
    { code, nonce: flow.nonce, state },
  );

  const claims = (result.idTokenClaims ?? {}) as Record<string, unknown>;
  if (claims.nonce !== flow.nonce) throw new Error("ID token nonce mismatch.");
  if (claims.tid !== getEnv().ENTRA_TENANT_ID) throw new Error("ID token is from another tenant.");
  const userId = typeof claims.oid === "string" ? claims.oid : null;
  if (!userId) throw new Error("ID token has no object id.");

  const email =
    (typeof claims.preferred_username === "string" && claims.preferred_username) ||
    (typeof claims.email === "string" && claims.email) ||
    userId;
  const name = (typeof claims.name === "string" && claims.name) || email;

  // The access and ID tokens are deliberately not kept: the app only needs
  // the identity and role, which now live in the server-side session.
  return { userId, name, email, role: roleFromClaims(claims.roles), returnTo: flow.returnTo };
}
