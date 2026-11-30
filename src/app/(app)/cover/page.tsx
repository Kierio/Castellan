import Link from "next/link";
import { Badge, Card, EmptyState, PageHeader, SeverityBadge, linkClass } from "@/components/ui";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { formatDate, relativeTime, titleCase } from "@/lib/format";
import { getCoverBrief } from "@/server/data/cover";

export const metadata = { title: "Cover" };

const dayLabel = (day: string | null) => {
  if (!day) return null;
  const [y, m, d] = day.split("-").map(Number);
  return formatDate(new Date(y, m - 1, d));
};

export default async function CoverPage() {
  const { user, cover, active, incidents, alerts, otherNewAlerts, failing, playbooks, now } = await getCoverBrief();
  const nothing = incidents.length === 0 && alerts.length === 0 && failing.length === 0;

  return (
    <div className="mx-auto max-w-4xl">
      <PageHeader
        title="Cover"
        description="For whoever is watching security while the analyst is away: what needs attention now, what to do about it, and who to call."
      />

      <Card
        title={active ? `${cover.deputy} is covering` : "Nobody is covering at the moment"}
        description={
          active
            ? [dayLabel(cover.from) && `from ${dayLabel(cover.from)}`, dayLabel(cover.until) ? `until ${dayLabel(cover.until)}` : "until switched off"]
                .filter(Boolean)
                .join(" ")
            : cover.enabled && cover.deputy
              ? `Cover by ${cover.deputy} is arranged${dayLabel(cover.from) ? ` from ${dayLabel(cover.from)}` : ""}${dayLabel(cover.until) ? ` until ${dayLabel(cover.until)}` : ""}, but is not in force today.`
              : "The analyst sets cover up in Settings before going away."
        }
        action={active ? <Badge tone="accent">Cover on</Badge> : <Badge>Cover off</Badge>}
      >
        {cover.guidance ? (
          <>
            <p className="text-xs font-medium text-ink-2">Instructions from the analyst</p>
            <p className="mt-1 whitespace-pre-wrap text-sm">{cover.guidance}</p>
          </>
        ) : (
          <p className="text-sm text-ink-2">No instructions have been written.</p>
        )}
        <p className="mt-3 text-xs text-ink-2">
          {user.role === "Admin"
            ? "You have the Admin role, so you can triage alerts and open incidents."
            : "You have read-only access: you can see everything here but not change it. To triage alerts or open an incident you need the Admin role in Entra ID."}
          {user.role === "Admin" && (
            <>
              {" "}
              <Link href="/settings?view=policy" className={linkClass}>
                Change cover
              </Link>
            </>
          )}
        </p>
      </Card>

      <h2 className="mb-2 mt-6 text-sm font-semibold">Needs attention now</h2>
      {nothing ? (
        <Card flush>
          <EmptyState title="Nothing urgent">
            No open incidents, no new high or critical alerts, and every data source is syncing.
            {otherNewAlerts > 0 && ` ${otherNewAlerts} lower-severity alert${otherNewAlerts === 1 ? "" : "s"} can wait for the analyst.`}
          </EmptyState>
        </Card>
      ) : (
        <div className="space-y-4">
          {incidents.length > 0 && (
            <Card title="Open incidents" description="Already being handled. Read the timeline before doing anything." flush>
              <ul>
                {incidents.map((i) => (
                  <li key={i.id} className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3 text-sm last:border-b-0">
                    <SeverityBadge severity={i.severity} />
                    <Link href={`/incidents/${i.id}`} className="font-medium hover:underline">
                      {i.ref}: {i.title}
                    </Link>
                    <span className="text-xs text-ink-2">
                      {titleCase(i.status)} · opened {formatDate(i.openedAt)}
                    </span>
                  </li>
                ))}
              </ul>
            </Card>
          )}
          {alerts.length > 0 && (
            <Card
              title="New high and critical alerts"
              description="Open each one. If it looks real, follow the matching playbook below and call the escalation contact."
              flush
            >
              <ul>
                {alerts.map((a) => (
                  <li key={a.id} className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3 text-sm last:border-b-0">
                    <SeverityBadge severity={a.severity} />
                    <Link href={`/alerts/${a.id}`} className="font-medium hover:underline">
                      {a.title}
                    </Link>
                    <span className="text-xs text-ink-2">
                      {SOURCE_LABEL[a.source] ?? a.source}
                      {a.entity && ` · ${a.entity}`} · {relativeTime(a.firstSeen, new Date(now))}
                    </span>
                  </li>
                ))}
              </ul>
              {otherNewAlerts > 0 && (
                <p className="border-t border-line px-4 py-2 text-xs text-ink-2">
                  {otherNewAlerts} lower-severity alert{otherNewAlerts === 1 ? "" : "s"} can wait for the analyst.
                </p>
              )}
            </Card>
          )}
          {failing.length > 0 && (
            <Card title="Data sources not syncing">
              <p className="text-sm">
                {failing.join(", ")}. Alerts from {failing.length === 1 ? "this tool" : "these tools"} are not reaching
                this app, so check {failing.length === 1 ? "its" : "their"} own portal until it is fixed.
              </p>
            </Card>
          )}
        </div>
      )}

      <h2 className="mb-2 mt-6 text-sm font-semibold">Playbooks</h2>
      <p className="mb-3 text-sm text-ink-2">
        Step-by-step guides for the common incidents. Opening an incident from an alert attaches the playbook as a
        checklist and starts a timeline.
      </p>
      <div className="space-y-2">
        {playbooks.map((p) => (
          <details key={p.slug} className="rounded-lg border border-line bg-surface">
            <summary className="cursor-pointer px-4 py-3 text-sm font-medium">
              {p.name}
              <span className="block text-xs font-normal text-ink-2">{p.summary}</span>
            </summary>
            <ol className="space-y-2 border-t border-line px-4 py-3 text-sm">
              {p.steps.map((step, index) => (
                <li key={index} className="grid grid-cols-[1.5rem_minmax(0,1fr)] gap-x-2">
                  <span className="tabular text-ink-2">{index + 1}.</span>
                  <span>
                    <span className="font-medium">{step.title}</span>
                    <span className="ml-2 text-xs text-ink-2">{step.phase}</span>
                    <span className="block text-ink-2">{step.detail}</span>
                  </span>
                </li>
              ))}
            </ol>
          </details>
        ))}
      </div>
    </div>
  );
}
