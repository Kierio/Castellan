// Shared by src/proxy.ts and the server auth code. Keep this file free of
// server-only imports so the proxy can load it.

const isProduction = process.env.NODE_ENV === "production";

/** `__Host-` pins the cookie to this host, HTTPS and path "/". */
export const SESSION_COOKIE = isProduction ? "__Host-secanalyst" : "secanalyst_session";
export const AUTH_STATE_COOKIE = "secanalyst_auth_state";
export const DEV_ROLE_COOKIE = "secanalyst_dev_role";

export const SESSION_HOURS = 8;

/** Only same-site relative paths are accepted as a post-sign-in destination. */
export function safeReturnTo(value: string | null | undefined): string {
  if (!value || !value.startsWith("/") || value.startsWith("//") || value.includes("\\")) {
    return "/";
  }
  if (value.startsWith("/auth/")) return "/";
  return value;
}
