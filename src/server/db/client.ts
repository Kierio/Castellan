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

/**
 * Apply pending migrations to an open connection and return the typed handle.
 *
 * Foreign keys are switched off for the duration. Some migrations rebuild a
 * table (create a copy, drop the original, rename), and with enforcement on,
 * dropping the original would cascade-delete every row that refers to it.
 * The setting cannot be changed inside a transaction, which is where the
 * migrator runs, so it is done here, and the result is checked afterwards.
 */
export function migrateSqlite(sqlite: Database.Database): Db {
  sqlite.pragma("foreign_keys = OFF");
  const db = drizzle(sqlite, { schema });
  migrate(db, { migrationsFolder: path.join(process.cwd(), "drizzle") });
  sqlite.pragma("foreign_keys = ON");
  const broken = sqlite.pragma("foreign_key_check") as unknown[];
  if (broken.length > 0) {
    throw new Error(`Database migration left ${broken.length} broken reference(s). Restore the last backup.`);
  }
  return db;
}

function open(file: string): Db {
  if (file !== ":memory:") {
    fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  }
  const sqlite = new Database(file);
  sqlite.pragma("journal_mode = WAL");
  sqlite.pragma("busy_timeout = 5000");
  sqlite.pragma("synchronous = NORMAL");
  return migrateSqlite(sqlite);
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
