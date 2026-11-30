import "server-only";
import { eq, sql, type SQL } from "drizzle-orm";
import { DAY_MS } from "@/lib/format";
import type { Db } from "@/server/db/client";
import { settings } from "@/server/db/schema";
import { exceptedSql, getSlaPolicy, slaDueSql } from "@/server/metrics";

// Live measures: figures the app already holds that show whether a control
// is working. A control can link to one, and its reading then sits beside the
// status you recorded, so a control marked "in place" that has stopped
// working is visible.

export type MeasureReading = {
  /** The figure itself, or null when there is nothing to measure yet. */
  value: number | null;
  /** The figure as shown to people, e.g. "91%". */
  display: string;
  /** Whether the target is met. Null when there is no data, or no target. */
  met: boolean | null;
  /** One sentence saying what was counted. */
  detail: string;
};

export type Measure = {
  key: string;
  label: string;
  description: string;
  targetLabel: string;
  evaluate(db: Db, now: Date): MeasureReading;
};

const NO_DATA = (detail: string): MeasureReading => ({ value: null, display: "No data", met: null, detail });

const num = (db: Db, query: SQL): number => db.get<{ n: number }>(query)?.n ?? 0;

function reading<T>(db: Db, key: string): T | null {
  const row = db.select().from(settings).where(eq(settings.key, key)).get();
  return row ? (row.value as T) : null;
}

const percent = (part: number, whole: number) => Math.round((part / whole) * 1000) / 10;
const pct = (value: number) => `${Number.isInteger(value) ? value : value.toFixed(1)}%`;
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

type IdentityReading = { users?: number; mfaRegistered?: number; globalAdmins?: number };

/** Devices that should carry an agent and be scanned: people's machines and servers. */
const MANAGED_TYPES = sql`a.type IN ('workstation', 'server', 'cloud')`;

function coverage(db: Db, seen: SQL, what: string): MeasureReading {
  const total = num(db, sql`SELECT count(*) AS n FROM asset a WHERE ${MANAGED_TYPES}`);
  if (total === 0) return NO_DATA("No workstations or servers are in the inventory yet.");
  const covered = num(db, sql`SELECT count(*) AS n FROM asset a WHERE ${MANAGED_TYPES} AND ${seen}`);
  const value = percent(covered, total);
  return {
    value,
    display: pct(value),
    met: covered === total,
    detail: `${covered} of ${plural(total, "workstation or server", "workstations and servers")} ${what}.`,
  };
}

export const MEASURES: Measure[] = [
  {
    key: "mfa_registered",
    label: "MFA registered",
    description: "Share of member accounts in Entra ID with a multi-factor method registered.",
    targetLabel: "100%",
    evaluate(db) {
      const r = reading<IdentityReading>(db, "reading.identity");
      if (!r || !r.users) return NO_DATA("Entra ID has not been synced yet.");
      const registered = r.mfaRegistered ?? 0;
      const value = percent(registered, r.users);
      return {
        value,
        display: pct(value),
        met: registered >= r.users,
        detail: `${registered} of ${plural(r.users, "user")} have MFA registered.`,
      };
    },
  },
  {
    key: "admin_mfa",
    label: "Administrators without MFA",
    description: "Accounts holding an admin role that have no multi-factor method registered.",
    targetLabel: "0",
    evaluate(db) {
      if (!reading<IdentityReading>(db, "reading.identity")) return NO_DATA("Entra ID has not been synced yet.");
      const rows = db.all<{ detail: string | null }>(
        sql`SELECT detail FROM posture_item WHERE source = 'entra' AND kind = 'mfa_gap'`,
      );
      const admins = rows.filter((row) => {
        try {
          return Boolean((JSON.parse(row.detail ?? "{}") as { isAdmin?: boolean }).isAdmin);
        } catch {
          return false;
        }
      }).length;
      return {
        value: admins,
        display: String(admins),
        met: admins === 0,
        detail: admins === 0 ? "Every administrator has MFA registered." : `${plural(admins, "administrator")} without MFA.`,
      };
    },
  },
  {
    key: "patch_sla_high_critical",
    label: "Critical and high findings inside their deadline",
    description:
      "Share of open critical and high vulnerability findings that are still inside the remediation deadline. Approved exceptions are left out.",
    targetLabel: "100%",
    evaluate(db, now) {
      if (num(db, sql`SELECT count(*) AS n FROM finding`) === 0) return NO_DATA("No scan results have been synced yet.");
      const t = now.getTime();
      const row = db.get<{ total: number; inside: number }>(
        sql`SELECT count(*) AS total, coalesce(sum(CASE WHEN due >= ${t} THEN 1 ELSE 0 END), 0) AS inside FROM (
              SELECT ${slaDueSql(getSlaPolicy())} AS due FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId
              WHERE f.state != 'fixed' AND v.severity >= 3 AND NOT ${exceptedSql(t)}
            ) WHERE due IS NOT NULL`,
      );
      const total = row?.total ?? 0;
      const inside = row?.inside ?? 0;
      if (total === 0) {
        return { value: 100, display: "100%", met: true, detail: "No critical or high findings are open." };
      }
      const value = percent(inside, total);
      return {
        value,
        display: pct(value),
        met: inside === total,
        detail: `${total - inside} of ${plural(total, "open critical or high finding", "open critical and high findings")} past the deadline.`,
      };
    },
  },
  {
    key: "kev_open",
    label: "Open findings exploited in the wild",
    description: "Open findings for vulnerabilities on the CISA Known Exploited Vulnerabilities list.",
    targetLabel: "0",
    evaluate(db) {
      if (num(db, sql`SELECT count(*) AS n FROM finding`) === 0) return NO_DATA("No scan results have been synced yet.");
      const open = num(
        db,
        sql`SELECT count(*) AS n FROM finding f JOIN vulnerability v ON v.id = f.vulnerabilityId WHERE f.state != 'fixed' AND v.kev = 1`,
      );
      return {
        value: open,
        display: String(open),
        met: open === 0,
        detail: open === 0 ? "No open finding is on the exploited list." : `${plural(open, "open finding")} on the exploited list.`,
      };
    },
  },
  {
    key: "edr_coverage",
    label: "Defender coverage",
    description: "Share of workstations and servers that Microsoft Defender reports on.",
    targetLabel: "100%",
    evaluate: (db) => coverage(db, sql`a.defenderSeenAt IS NOT NULL`, "report to Defender"),
  },
  {
    key: "scanner_coverage",
    label: "Vulnerability scan coverage",
    description: "Share of workstations and servers the vulnerability scanner reports on.",
    targetLabel: "100%",
    evaluate: (db) =>
      coverage(db, sql`(a.tenableSeenAt IS NOT NULL OR a.qualysSeenAt IS NOT NULL)`, "are covered by the scanner"),
  },
  {
    key: "unmanaged_devices",
    label: "Devices only the network sees",
    description: "Devices Auvik sees on the network that no scanner, Defender agent or Azure subscription knows about.",
    targetLabel: "0",
    evaluate(db) {
      if (num(db, sql`SELECT count(*) AS n FROM asset WHERE auvikSeenAt IS NOT NULL`) === 0) {
        return NO_DATA("Auvik has not been synced yet.");
      }
      const only = num(
        db,
        sql`SELECT count(*) AS n FROM asset WHERE auvikSeenAt IS NOT NULL AND tenableSeenAt IS NULL AND qualysSeenAt IS NULL
            AND defenderSeenAt IS NULL AND azureSeenAt IS NULL`,
      );
      return {
        value: only,
        display: String(only),
        met: only === 0,
        detail: only === 0 ? "Every device on the network is known to another tool." : `${plural(only, "device")} seen only by Auvik.`,
      };
    },
  },
  {
    key: "secure_score",
    label: "Microsoft Secure Score",
    description: "Microsoft's own score for the tenant. Shown for information; it has no pass mark here.",
    targetLabel: "No set target",
    evaluate(db) {
      const r = reading<{ current?: number; max?: number }>(db, "reading.score.m365");
      if (!r || !r.max) return NO_DATA("Defender has not been synced yet.");
      const value = percent(r.current ?? 0, r.max);
      return {
        value,
        display: pct(value),
        met: null,
        detail: `${Math.round(r.current ?? 0)} of ${Math.round(r.max)} points.`,
      };
    },
  },
  {
    key: "global_admins",
    label: "Global Administrators",
    description: "Number of Global Administrator role assignments in Entra ID.",
    targetLabel: "Fewer than 5",
    evaluate(db) {
      const r = reading<IdentityReading>(db, "reading.identity");
      if (!r || r.globalAdmins == null) return NO_DATA("Entra ID has not been synced yet.");
      return {
        value: r.globalAdmins,
        display: String(r.globalAdmins),
        met: r.globalAdmins < 5,
        detail: `${plural(r.globalAdmins, "Global Administrator assignment")}.`,
      };
    },
  },
  {
    key: "stale_accounts",
    label: "Stale accounts",
    description: "Enabled accounts that have not signed in for a long time, a sign that a leaver was missed.",
    targetLabel: "0",
    evaluate(db) {
      if (!reading<IdentityReading>(db, "reading.identity")) return NO_DATA("Entra ID has not been synced yet.");
      const stale = num(db, sql`SELECT count(*) AS n FROM posture_item WHERE source = 'entra' AND kind = 'stale_user'`);
      return {
        value: stale,
        display: String(stale),
        met: stale === 0,
        detail: stale === 0 ? "No stale accounts are reported." : `${plural(stale, "enabled account")} with no recent sign-in.`,
      };
    },
  },
  {
    key: "tasks_on_time",
    label: "Recurring tasks done on time",
    description: "Share of recurring tasks due in the last 90 days that were completed by their due date.",
    targetLabel: "At least 90%",
    evaluate(db, now) {
      const t = now.getTime();
      const row = db.get<{ total: number; onTime: number }>(
        sql`SELECT count(*) AS total,
              coalesce(sum(CASE WHEN completedAt IS NOT NULL AND completedAt <= dueAt THEN 1 ELSE 0 END), 0) AS onTime
            FROM task_instance WHERE dueAt >= ${t - 90 * DAY_MS} AND dueAt < ${t}`,
      );
      const total = row?.total ?? 0;
      if (total === 0) return NO_DATA("No recurring task has fallen due yet.");
      const value = percent(row?.onTime ?? 0, total);
      return {
        value,
        display: pct(value),
        met: value >= 90,
        detail: `${row?.onTime ?? 0} of ${plural(total, "task")} due in the last 90 days were done on time.`,
      };
    },
  },
  {
    key: "risk_reviews_current",
    label: "Risks past their review date",
    description: "Open risks in the register whose review date has passed.",
    targetLabel: "0",
    evaluate(db, now) {
      const total = num(db, sql`SELECT count(*) AS n FROM risk WHERE status != 'closed'`);
      if (total === 0) return NO_DATA("The risk register is empty.");
      const overdue = num(
        db,
        sql`SELECT count(*) AS n FROM risk WHERE status != 'closed' AND reviewAt IS NOT NULL AND reviewAt < ${now.getTime()}`,
      );
      return {
        value: overdue,
        display: String(overdue),
        met: overdue === 0,
        detail: `${overdue} of ${plural(total, "open risk")} past the review date.`,
      };
    },
  },
  {
    key: "incidents_lessons",
    label: "Closed incidents with lessons recorded",
    description: "Share of incidents closed in the last 12 months that have lessons learned written up.",
    targetLabel: "100%",
    evaluate(db, now) {
      const since = now.getTime() - 365 * DAY_MS;
      const row = db.get<{ total: number; withLessons: number }>(
        sql`SELECT count(*) AS total,
              coalesce(sum(CASE WHEN lessons IS NOT NULL AND trim(lessons) != '' THEN 1 ELSE 0 END), 0) AS withLessons
            FROM incident WHERE status = 'closed' AND closedAt >= ${since}`,
      );
      const total = row?.total ?? 0;
      if (total === 0) return NO_DATA("No incident has been closed in the last 12 months.");
      const value = percent(row?.withLessons ?? 0, total);
      return {
        value,
        display: pct(value),
        met: (row?.withLessons ?? 0) === total,
        detail: `${row?.withLessons ?? 0} of ${plural(total, "closed incident")} have lessons recorded.`,
      };
    },
  },
  {
    key: "supplier_reviews_current",
    label: "Suppliers past their review date",
    description: "Active suppliers in the register whose security review date has passed.",
    targetLabel: "0",
    evaluate(db, now) {
      if (num(db, sql`SELECT count(*) AS n FROM supplier`) === 0) return NO_DATA("The supplier register is empty.");
      const active = num(db, sql`SELECT count(*) AS n FROM supplier WHERE status = 'active'`);
      const overdue = num(
        db,
        sql`SELECT count(*) AS n FROM supplier WHERE status = 'active' AND nextReviewAt IS NOT NULL AND nextReviewAt < ${now.getTime()}`,
      );
      const undated = num(db, sql`SELECT count(*) AS n FROM supplier WHERE status = 'active' AND nextReviewAt IS NULL`);
      return {
        value: overdue,
        display: String(overdue),
        met: overdue === 0,
        detail:
          `${overdue} of ${plural(active, "active supplier")} past the review date.` +
          (undated > 0 ? ` ${undated} ${undated === 1 ? "has" : "have"} no review date set.` : ""),
      };
    },
  },
  {
    key: "policy_reviews_current",
    label: "Policies past their review date",
    description: "Approved policies in the register whose review date has passed.",
    targetLabel: "0",
    evaluate(db, now) {
      if (num(db, sql`SELECT count(*) AS n FROM policy_doc`) === 0) return NO_DATA("The policy register is empty.");
      const approved = num(db, sql`SELECT count(*) AS n FROM policy_doc WHERE status = 'approved'`);
      const overdue = num(
        db,
        sql`SELECT count(*) AS n FROM policy_doc WHERE status = 'approved' AND nextReviewAt IS NOT NULL AND nextReviewAt < ${now.getTime()}`,
      );
      const undated = num(db, sql`SELECT count(*) AS n FROM policy_doc WHERE status = 'approved' AND nextReviewAt IS NULL`);
      return {
        value: overdue,
        display: String(overdue),
        met: overdue === 0,
        detail:
          `${overdue} of ${plural(approved, "approved policy", "approved policies")} past the review date.` +
          (undated > 0 ? ` ${undated} ${undated === 1 ? "has" : "have"} no review date set.` : ""),
      };
    },
  },
];

export const MEASURE_KEYS = MEASURES.map((m) => m.key);

const BY_KEY = new Map(MEASURES.map((m) => [m.key, m]));

export function getMeasure(key: string | null | undefined): Measure | null {
  return key ? (BY_KEY.get(key) ?? null) : null;
}

/** Evaluate each of the given measures once. Unknown keys are skipped. */
export function evaluateMeasures(db: Db, now: Date, keys: Iterable<string | null>): Map<string, MeasureReading> {
  const out = new Map<string, MeasureReading>();
  for (const key of keys) {
    if (!key || out.has(key)) continue;
    const measure = BY_KEY.get(key);
    if (measure) out.set(key, measure.evaluate(db, now));
  }
  return out;
}
