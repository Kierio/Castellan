import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

// These tests read the source tree and fail when code that touches data is
// added without an authorisation check. They are the safety net behind the
// rule "every query, route handler and server action checks the session".

const ROOT = path.resolve(__dirname, "..");
const SRC = path.join(ROOT, "src");

function walk(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? walk(full) : [full];
  });
}

const rel = (file: string) => path.relative(ROOT, file).split(path.sep).join("/");
const files = walk(SRC).filter((f) => /\.(ts|tsx)$/.test(f));
const read = (file: string) => fs.readFileSync(file, "utf8");

/** Route handlers that must work without a session, each for a stated reason. */
const PUBLIC_ROUTES = new Set([
  "src/app/auth/sign-in/route.ts", // where unauthenticated users start
  "src/app/auth/callback/route.ts", // Entra redirects here before a session exists
  "src/app/api/health/route.ts", // liveness probe, reveals only up/down
]);

describe("authorisation coverage", () => {
  it("every route handler checks the session or is explicitly public", () => {
    const routes = files.filter((f) => /[\\/]route\.ts$/.test(f));
    expect(routes.length).toBeGreaterThan(0);
    const unguarded = routes
      .filter((f) => !PUBLIC_ROUTES.has(rel(f)))
      .filter((f) => !/require(User|Admin)\(/.test(read(f)))
      .map(rel);
    expect(unguarded).toEqual([]);
  });

  it("the public route list has no stale entries", () => {
    for (const route of PUBLIC_ROUTES) expect(fs.existsSync(path.join(ROOT, route)), route).toBe(true);
  });

  it("every server action is built with adminAction or userAction", () => {
    const actionFiles = files.filter((f) => /^\s*["']use server["']/.test(read(f)));
    expect(actionFiles.length).toBeGreaterThan(5);
    const problems: string[] = [];
    for (const file of actionFiles) {
      const source = read(file);
      for (const match of source.matchAll(/^export\s+(.*)$/gm)) {
        const declaration = match[1];
        const name = /^const\s+(\w+)\s*=/.exec(declaration)?.[1];
        const after = source.slice(match.index, match.index + 200);
        if (!name || !/=\s*(adminAction|userAction)\(/.test(after)) {
          problems.push(`${rel(file)}: export ${declaration.slice(0, 60)}`);
        }
      }
    }
    expect(problems).toEqual([]);
  });

  it("only sign-out and the dev role switch are open to non-admins", () => {
    const userActions = files
      .filter((f) => /^\s*["']use server["']/.test(read(f)))
      .flatMap((f) => [...read(f).matchAll(/export const (\w+)\s*=\s*userAction\(/g)].map((m) => m[1]));
    expect(userActions.sort()).toEqual(["setDevRole", "signOut"]);
  });

  it("every page query checks the session first", () => {
    const dataFiles = files.filter((f) => rel(f).startsWith("src/server/data/"));
    expect(dataFiles.length).toBeGreaterThan(8);
    const unguarded: string[] = [];
    for (const file of dataFiles) {
      const source = read(file);
      for (const match of source.matchAll(/export async function (\w+)/g)) {
        // The guard must come before the function touches the database or
        // awaits anything else.
        const body = source.slice(match.index, match.index + 700);
        const guard = body.search(/await require(User|Admin)\(/);
        const firstWork = body.search(/getDb\(|await (?!require(User|Admin)\()/);
        if (guard < 0 || (firstWork >= 0 && firstWork < guard)) {
          unguarded.push(`${rel(file)}: ${match[1]}`);
        }
      }
    }
    expect(unguarded).toEqual([]);
  });

  it("every page inside the app loads its data through a guarded module", () => {
    const pages = files.filter((f) => rel(f).startsWith("src/app/(app)/") && /[\\/]page\.tsx$/.test(f));
    expect(pages.length).toBeGreaterThan(12);
    const unguarded = pages
      .filter((f) => !/from "@\/server\/(data\/[\w-]+|auth\/guard)"/.test(read(f)))
      .map(rel);
    expect(unguarded).toEqual([]);
  });

  it("client components never import server-only modules", () => {
    const offenders = files
      .filter((f) => /^\s*["']use client["']/.test(read(f)))
      .filter((f) => /from "@\/server\/(?!actions\/)/.test(read(f).replace(/import type [^;]+;/g, "")))
      .map(rel);
    expect(offenders).toEqual([]);
  });
});

describe("secrets hygiene", () => {
  it("no source file embeds something that looks like a credential", () => {
    const patterns = [
      /Bearer\s+[A-Za-z0-9._-]{20,}/,
      /(secret|api[_-]?key|token|password)\s*[:=]\s*["'][A-Za-z0-9+/=_-]{16,}["']/i,
      /-----BEGIN (RSA |EC )?PRIVATE KEY-----/,
    ];
    const hits = files.filter((f) => patterns.some((p) => p.test(read(f)))).map(rel);
    expect(hits).toEqual([]);
  });

  it(".env.example contains no real values for secrets", () => {
    const example = read(path.join(ROOT, ".env.example"));
    for (const line of example.split("\n")) {
      const match = /^(\w*(SECRET|KEY|TOKEN|WEBHOOK_URL)\w*)=(.*)$/.exec(line.trim());
      if (match && !match[1].endsWith("_PATH")) expect(match[3], match[1]).toBe("");
    }
  });
});
