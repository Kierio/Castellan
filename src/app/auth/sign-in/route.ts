import { NextResponse, type NextRequest } from "next/server";
import { AUTH_STATE_COOKIE, safeReturnTo } from "@/lib/auth-constants";
import { beginSignIn } from "@/server/auth/entra";
import { getEnv } from "@/server/env";

// Public by design: this is where unauthenticated users start.
export async function GET(request: NextRequest) {
  const env = getEnv();
  const returnTo = safeReturnTo(request.nextUrl.searchParams.get("returnTo"));
  if (env.authMode === "dev") {
    return NextResponse.redirect(new URL(returnTo, env.APP_BASE_URL));
  }

  try {
    const { url, state } = await beginSignIn(returnTo);
    const response = NextResponse.redirect(url);
    response.cookies.set(AUTH_STATE_COOKIE, state, {
      httpOnly: true,
      secure: env.isProduction,
      sameSite: "lax",
      path: "/auth",
      maxAge: 600,
    });
    return response;
  } catch (error) {
    console.error("sign-in start failed:", error instanceof Error ? error.message : error);
    return NextResponse.redirect(new URL("/auth/error?reason=config", env.APP_BASE_URL));
  }
}
