import { sql } from "drizzle-orm";
import { NextResponse } from "next/server";
import { getDb } from "@/server/db/client";

export const dynamic = "force-dynamic";

// Public by design: a liveness probe for the reverse proxy and monitoring.
// It reveals nothing beyond "up" or "down".
export function GET() {
  try {
    getDb().get(sql`SELECT 1`);
    return NextResponse.json({ status: "ok" });
  } catch {
    return NextResponse.json({ status: "error" }, { status: 503 });
  }
}
