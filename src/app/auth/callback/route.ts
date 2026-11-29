import { timingSafeEqual } from "node:crypto";
import { NextResponse, type NextRequest } from "next/server";
import { AUTH_STATE_COOKIE, SESSION_COOKIE } from "@/lib/auth-constants";
import { audit } from "@/server/audit";
import { completeSignIn } from "@/server/auth/entra";
import { createSession } from "@/server/auth/session";
import { getEnv } from "@/server/env";

const sameString = (a: string, b: string) =>
  a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

// Public by design: Entra redirects the browser here before a session exists.
export async function GET(request: NextRequest) {
  const env = getEnv();
  const to = (path: string) => NextResponse.redirect(new URL(path, env.APP_BASE_URL));
  if (env.authMode !== "entra") return to("/");

  const params = request.nextUrl.searchParams;
  const state = params.get("state");
  const code = params.get("code");
  const cookieState = request.cookies.get(AUTH_STATE_COOKIE)?.value;

  if (params.get("error")) {
    audit("anonymous", "auth.sign_in_failed", null, { error: params.get("error") });
    return to("/auth/error?reason=provider");
  }
  // The state must match the cookie set on this browser when sign-in began,
  // which stops an attacker completing their own sign-in in a victim's browser.
  if (!state || !code || !cookieState || !sameString(state, cookieState)) {
    return to("/auth/error?reason=state");
  }

  try {
    const result = await completeSignIn(code, state);
    if (!result.role) {
      audit(result.email, "auth.sign_in_denied", null, { reason: "no app role" });
      return to("/auth/denied");
    }
    const { token, expiresAt } = createSession({
      id: result.userId,
      name: result.name,
      email: result.email,
      role: result.role,
    });
    audit(result.email, "auth.sign_in", null, { role: result.role });

    const response = to(result.returnTo);
    response.cookies.set(SESSION_COOKIE, token, {
      httpOnly: true,
      secure: env.isProduction,
      sameSite: "lax",
      path: "/",
      expires: expiresAt,
    });
    response.cookies.set(AUTH_STATE_COOKIE, "", { path: "/auth", maxAge: 0 });
    return response;
  } catch (error) {
    console.error("sign-in failed:", error instanceof Error ? error.message : error);
    audit("anonymous", "auth.sign_in_failed", null, { error: "exchange" });
    return to("/auth/error?reason=exchange");
  }
}
