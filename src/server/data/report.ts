import "server-only";
import { requireUser } from "@/server/auth/guard";
import { buildMonthlyReport, loadFrozenReport, parseMonth } from "@/server/reports/monthly";
import { getSetting } from "@/server/settings";

export { parseMonth };

/**
 * The report for a month. A closed month shows its frozen copy when one
 * exists, so the figures do not drift after the report has been issued; the
 * month in progress is always built from live data.
 */
export async function getMonthlyReport(monthParam: string | undefined) {
  await requireUser();
  const now = new Date();
  const month = parseMonth(monthParam, now);
  const frozen = month.isCurrent ? null : loadFrozenReport(month.key);
  const report = frozen?.report ?? buildMonthlyReport(month.key, now);
  return {
    ...report,
    month,
    frozenAt: frozen?.frozenAt ?? null,
    // Commentary is the analyst's and stays editable after the figures are frozen.
    notes: getSetting<string>(`report.notes.${month.key}`, ""),
  };
}
