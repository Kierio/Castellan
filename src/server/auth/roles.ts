import type { Role } from "@/server/db/schema";

/**
 * Map the Entra `roles` claim to an app role. Anything without an explicit
 * role is denied: "assignment required" does not stop Global Administrators
 * from obtaining a token, so the app must check for itself.
 */
export function roleFromClaims(roles: unknown): Role | null {
  if (!Array.isArray(roles)) return null;
  if (roles.includes("Admin")) return "Admin";
  if (roles.includes("Viewer")) return "Viewer";
  return null;
}
