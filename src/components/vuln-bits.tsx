import { Badge, TabLinks, type Tone } from "@/components/ui";
import { DAY_MS, formatDate } from "@/lib/format";
import { DUE_SOON_DAYS } from "@/server/domain/sla";

export function VulnTabs({
  current,
  counts,
}: {
  current: "vulnerabilities" | "fixes" | "remediation" | "exceptions";
  counts: { remediation: number; exceptions: number };
}) {
  return (
    <TabLinks
      current={current}
      tabs={[
        { key: "vulnerabilities", label: "Vulnerabilities", href: "/vulnerabilities" },
        { key: "fixes", label: "By fix", href: "/vulnerabilities/fixes" },
        { key: "remediation", label: "Remediation", href: "/vulnerabilities/remediation", count: counts.remediation },
        { key: "exceptions", label: "Exceptions", href: "/vulnerabilities/exceptions", count: counts.exceptions },
      ]}
    />
  );
}

/** Where a due date stands against the SLA clock. */
export function SlaBadge({ dueAt, now, excepted = false }: { dueAt: number | null; now: number; excepted?: boolean }) {
  if (excepted) return <Badge tone="accent">Exception</Badge>;
  if (dueAt == null) return <span className="text-muted">–</span>;
  const days = Math.ceil(Math.abs(dueAt - now) / DAY_MS);
  if (dueAt < now) {
    return <Badge tone="critical">Past SLA by {days} day{days === 1 ? "" : "s"}</Badge>;
  }
  if (dueAt - now <= DUE_SOON_DAYS * DAY_MS) {
    return <Badge tone="warning">Due in {days} day{days === 1 ? "" : "s"}</Badge>;
  }
  return <span className="whitespace-nowrap text-ink-2">Due {formatDate(dueAt)}</span>;
}

export function KevBadge({ ransomware = false }: { ransomware?: boolean }) {
  return (
    <Badge tone="critical">
      <span title="On the CISA Known Exploited Vulnerabilities list">
        Exploited{ransomware ? " · ransomware" : ""}
      </span>
    </Badge>
  );
}

export const REMEDIATION_STATUS: Record<string, { label: string; tone: Tone }> = {
  open: { label: "Open", tone: "accent" },
  in_progress: { label: "In progress", tone: "accent" },
  awaiting_scan: { label: "Fix reported, awaiting scan", tone: "warning" },
  done: { label: "Confirmed fixed", tone: "good" },
  cancelled: { label: "Cancelled", tone: "neutral" },
};

export function RemediationStatus({ status }: { status: string }) {
  const s = REMEDIATION_STATUS[status] ?? { label: status, tone: "neutral" as Tone };
  return <Badge tone={s.tone}>{s.label}</Badge>;
}

export function JiraRef({
  jiraKey,
  url,
  status,
}: {
  jiraKey: string | null;
  url: string | null;
  status: string | null;
}) {
  if (!jiraKey) return <span className="text-muted">No issue</span>;
  return (
    <span className="whitespace-nowrap">
      {url ? (
        <a href={url} target="_blank" rel="noopener noreferrer" className="text-accent-ink hover:underline">
          {jiraKey}
        </a>
      ) : (
        <span title="Placeholder: Jira is not connected">{jiraKey}</span>
      )}
      {status && <span className="text-ink-2"> · {status}</span>}
    </span>
  );
}
