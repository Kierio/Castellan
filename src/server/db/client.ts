import "server-only";
import fs from "node:fs";
import path from "node:path";
import Database from "better-sqlite3";
import { drizzle, type BetterSQLite3Database } from "drizzle-orm/better-sqlite3";
import { migrate } from "drizzle-orm/better-sqlite3/migrator";
import { getEnv } from "@/server/env";
import * as schema from "./schema";

export type Db = BetterSQLite3Database<typeof schema>;

const globalForDb = globalThis as unknown as { __secanalystDb?: Db };

function open(file: string): Db {
  if (file !== ":memory:") {
    fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  }
  const sqlite = new Database(file);
  sqlite.pragma("journal_mode = WAL");
  sqlite.pragma("foreign_keys = ON");
  sqlite.pragma("busy_timeout = 5000");
  sqlite.pragma("synchronous = NORMAL");
  const db = drizzle(sqlite, { schema });
  migrate(db, { migrationsFolder: path.join(process.cwd(), "drizzle") });
  return db;
}

/** Process-wide database handle. Migrations run when it is first opened. */
export function getDb(): Db {
  if (!globalForDb.__secanalystDb) {
    globalForDb.__secanalystDb = open(getEnv().DATABASE_PATH);
  }
  return globalForDb.__secanalystDb;
}

/** Fresh in-memory database for tests. */
export function createTestDb(): Db {
  return open(":memory:");
}

/** Replace the process-wide handle (tests only). */
export function setDbForTests(db: Db) {
  globalForDb.__secanalystDb = db;
}
