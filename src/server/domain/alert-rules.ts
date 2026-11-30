import type { AlertRuleRow } from "@/server/db/schema";

// Suppression rules close known-benign alerts as they arrive. Everything here
// is pure so the matching can be tested without a database.

/** A rule can run for at most this long before someone has to renew it. */
export const RULE_MAX_DAYS = 365;
/** Default ceiling: rules leave High and Critical alone unless told otherwise. */
export const RULE_DEFAULT_MAX_SEVERITY = 2;

export type RuleLike = Pick<
  AlertRuleRow,
  "source" | "titleContains" | "entityContains" | "maxSeverity" | "expiresAt" | "revokedAt"
>;

export type AlertLike = {
  source: string;
  title: string;
  entity?: string | null;
  severity: number;
};

export type RuleState = "active" | "expired" | "revoked";

export function ruleState(rule: Pick<RuleLike, "expiresAt" | "revokedAt">, now: Date): RuleState {
  if (rule.revokedAt) return "revoked";
  return rule.expiresAt.getTime() <= now.getTime() ? "expired" : "active";
}

const contains = (haystack: string | null | undefined, needle: string) =>
  (haystack ?? "").toLowerCase().includes(needle.trim().toLowerCase());

/**
 * True when the rule covers the alert: the rule is live, the alert is no more
 * severe than the rule allows, and the source, title and entity all match.
 */
export function ruleApplies(rule: RuleLike, alert: AlertLike, now: Date): boolean {
  if (ruleState(rule, now) !== "active") return false;
  if (alert.severity > rule.maxSeverity) return false;
  if (rule.source && rule.source !== alert.source) return false;
  // An empty pattern would match everything, so it matches nothing.
  if (!rule.titleContains.trim() || !contains(alert.title, rule.titleContains)) return false;
  if (rule.entityContains && rule.entityContains.trim() && !contains(alert.entity, rule.entityContains)) return false;
  return true;
}

/** The first rule that covers the alert, oldest rule first. */
export function firstMatchingRule<R extends RuleLike>(rules: R[], alert: AlertLike, now: Date): R | null {
  return rules.find((rule) => ruleApplies(rule, alert, now)) ?? null;
}
