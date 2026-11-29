// Runs once when the Next.js server starts: opens the database (applying
// migrations), loads reference content and starts the background sync.
export async function register() {
  if (process.env.NEXT_RUNTIME !== "nodejs") return;
  if (process.env.NEXT_PHASE === "phase-production-build") return;
  const { getEnv } = await import("@/server/env");
  getEnv(); // Fail fast on invalid configuration.
  const { startScheduler } = await import("@/server/sync/scheduler");
  startScheduler();
}
