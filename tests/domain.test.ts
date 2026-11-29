import { describe, expect, it } from "vitest";
import { safeReturnTo } from "@/lib/auth-constants";
import { roleFromClaims } from "@/server/auth/roles";
import { compliancePercent } from "@/server/domain/compliance";
import { riskLevel, riskScore } from "@/server/domain/risk";
import { DEFAULT_SLA, slaDays, slaDueAt, slaState } from "@/server/domain/sla";
import { isoWeek, periodFor } from "@/server/domain/tasks";

const DAY = 86_400_000;

describe("SLA", () => {
  it("uses the window for each severity", () => {
    expect(slaDays(4, false, DEFAULT_SLA)).toBe(7);
    expect(slaDays(3, false, DEFAULT_SLA)).toBe(14);
    expect(slaDays(2, false, DEFAULT_SLA)).toBe(30);
    expect(slaDays(1, false, DEFAULT_SLA)).toBe(90);
    expect(slaDays(0, false, DEFAULT_SLA)).toBeNull();
  });

  it("shortens the window for exploited vulnerabilities, never lengthens it", () => {
    expect(slaDays(1, true, DEFAULT_SLA)).toBe(7);
    expect(slaDays(2, true, DEFAULT_SLA)).toBe(7);
    expect(slaDays(4, true, { ...DEFAULT_SLA, critical: 3, kev: 7 })).toBe(3);
    expect(slaDays(0, true, DEFAULT_SLA)).toBe(7);
  });

  it("dates the deadline from first seen", () => {
    const first = new Date(2026, 10, 1);
    expect(slaDueAt(first, 3, false, DEFAULT_SLA)?.getTime()).toBe(first.getTime() + 14 * DAY);
    expect(slaDueAt(first, 0, false, DEFAULT_SLA)).toBeNull();
  });

  it("classifies a deadline", () => {
    const now = new Date(2026, 10, 15, 12);
    expect(slaState(new Date(now.getTime() - 1), now)).toBe("breached");
    expect(slaState(new Date(now.getTime() + 2 * DAY), now)).toBe("due_soon");
    expect(slaState(new Date(now.getTime() + 10 * DAY), now)).toBe("on_track");
    expect(slaState(null, now)).toBe("none");
  });
});

describe("risk scoring", () => {
  it("multiplies likelihood by impact", () => {
    expect(riskScore(4, 5)).toBe(20);
  });
  it("bands the 5×5 matrix", () => {
    expect(riskLevel(1)).toBe("low");
    expect(riskLevel(5)).toBe("low");
    expect(riskLevel(6)).toBe("medium");
    expect(riskLevel(11)).toBe("medium");
    expect(riskLevel(12)).toBe("high");
    expect(riskLevel(19)).toBe("high");
    expect(riskLevel(20)).toBe("critical");
    expect(riskLevel(25)).toBe("critical");
  });
});

describe("compliance progress", () => {
  it("counts partial as half and ignores not-applicable", () => {
    expect(compliancePercent({ implemented: 2, partial: 2, not_started: 0, not_applicable: 6 })).toBe(75);
    expect(compliancePercent({ implemented: 0, partial: 0, not_started: 4, not_applicable: 0 })).toBe(0);
  });
  it("is undefined when nothing applies", () => {
    expect(compliancePercent({ implemented: 0, partial: 0, not_started: 0, not_applicable: 3 })).toBeNull();
  });
});

describe("recurring task periods", () => {
  it("skips weekends for daily tasks", () => {
    expect(periodFor("daily", new Date(2026, 10, 28))).toBeNull(); // Saturday
    expect(periodFor("daily", new Date(2026, 10, 29))).toBeNull(); // Sunday
    expect(periodFor("daily", new Date(2026, 10, 30))?.key).toBe("2026-11-30");
  });

  it("uses ISO weeks, due at the end of Sunday", () => {
    expect(isoWeek(new Date(2026, 10, 29))).toEqual({ year: 2026, week: 48 });
    const p = periodFor("weekly", new Date(2026, 10, 25, 9)); // Wednesday
    expect(p?.key).toBe("2026-W48");
    expect(p?.dueAt.getDay()).toBe(0);
    expect(p?.dueAt.getDate()).toBe(29);
    // A task created on the last day of its week is not already overdue.
    const sunday = new Date(2026, 10, 29, 10);
    expect(periodFor("weekly", sunday)!.dueAt.getTime()).toBeGreaterThan(sunday.getTime());
  });

  it("puts 1 January in the right ISO year", () => {
    expect(isoWeek(new Date(2027, 0, 1))).toEqual({ year: 2026, week: 53 });
  });

  it("ends monthly, quarterly and annual periods on their last day", () => {
    const d = new Date(2026, 10, 12);
    expect(periodFor("monthly", d)).toMatchObject({ key: "2026-11" });
    expect(periodFor("monthly", d)!.dueAt.getDate()).toBe(30);
    expect(periodFor("quarterly", d)).toMatchObject({ key: "2026-Q4" });
    expect(periodFor("quarterly", d)!.dueAt.getMonth()).toBe(11);
    expect(periodFor("quarterly", d)!.dueAt.getDate()).toBe(31);
    expect(periodFor("annual", d)).toMatchObject({ key: "2026" });
  });
});

describe("sign-in", () => {
  it("maps Entra app roles and denies everything else", () => {
    expect(roleFromClaims(["Admin"])).toBe("Admin");
    expect(roleFromClaims(["Viewer"])).toBe("Viewer");
    expect(roleFromClaims(["Viewer", "Admin"])).toBe("Admin");
    expect(roleFromClaims(["admin"])).toBeNull();
    expect(roleFromClaims([])).toBeNull();
    expect(roleFromClaims(undefined)).toBeNull();
    expect(roleFromClaims("Admin")).toBeNull();
  });

  it("only returns to same-site paths after sign-in", () => {
    expect(safeReturnTo("/vulnerabilities?severity=4")).toBe("/vulnerabilities?severity=4");
    expect(safeReturnTo("https://evil.example/")).toBe("/");
    expect(safeReturnTo("//evil.example/")).toBe("/");
    expect(safeReturnTo("/\\evil.example")).toBe("/");
    expect(safeReturnTo("/auth/sign-in")).toBe("/");
    expect(safeReturnTo(null)).toBe("/");
  });
});
