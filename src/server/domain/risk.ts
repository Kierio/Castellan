export type RiskLevel = "low" | "medium" | "high" | "critical";

export const RISK_CATEGORIES = [
  "Cyber attack",
  "Identity & access",
  "Data protection",
  "Resilience",
  "Third party",
  "People",
  "Compliance",
  "Physical",
] as const;

export const LIKELIHOOD_LABELS = ["Rare", "Unlikely", "Possible", "Likely", "Almost certain"];
export const IMPACT_LABELS = ["Negligible", "Minor", "Moderate", "Major", "Severe"];

export function riskScore(likelihood: number, impact: number): number {
  return likelihood * impact;
}

/** 5×5 banding: 1–5 low, 6–11 medium, 12–19 high, 20–25 critical. */
export function riskLevel(score: number): RiskLevel {
  if (score >= 20) return "critical";
  if (score >= 12) return "high";
  if (score >= 6) return "medium";
  return "low";
}

export const RISK_LEVEL_LABEL: Record<RiskLevel, string> = {
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};
