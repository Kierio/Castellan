import Link from "next/link";
import { ChevronRight } from "lucide-react";
import { DayColumns, TrendChart } from "@/components/charts";
import { Badge, Card, EmptyState, PageHeader, StatTile, ToneDot, linkClass, type Tone } from "@/components/ui";
import { CONNECTOR_META, type ConnectorId } from "@/lib/connectors-meta";
import { formatNumber, relativeTime } from "@/lib/format";
import { getDashboard } from "@/server/data/dashboard";

export const metadata = { title: "Dashboard" };

const pct = (current: number, max: number) => (max > 0 ? Math.round((current / max) * 100) : 0);

export default async function DashboardPage() {
  const d = await getDashboard();
  const m = d.metrics;
  const critical = m["vuln.open.critical"];
  const high = m["vuln.open.high"];
  const openTotal = critical + high + m["vuln.open.medium"] + m["vuln.open.low"];

  const severityBars: { label: string; value: number; tone: Tone; href: string }[] = [
    { label: "Critical", value: critical, tone: "critical", href: "/vulnerabilities?severity=4" },
    { label: "High", value: high, tone: "serious", href: "/vulnerabilities?severity=3" },
    { label: "Medium", value: m["vuln.open.medium"], tone: "warning", href: "/vulnerabilities?severity=2" },
    { label: "Low", value: m["vuln.open.low"], tone: "neutral", href: "/vulnerabilities?severity=1" },
  ];
  const maxBar = Math.max(1, ...severityBars.map((b) => b.value));
  const barColor: Record<Tone, string> = {
    critical: "bg-critical",
    serious: "bg-serious",
    warning: "bg-warning",
    neutral: "bg-low",
    accent: "bg-accent",
    good: "bg-good",
  };

  const mfaPct = d.identity ? pct(d.identity.mfaRegistered, d.identity.users) : null;

  return (
    <>
      <PageHeader
        title="Security posture"
        description="Where the estate stands right now, and what needs you today."
      />

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile
          label="Open critical and high"
          value={formatNumber(critical + high)}
          sub={`${critical} critical · ${high} high`}
          tone={critical > 0 ? "critical" : high > 0 ? "serious" : "good"}
          href="/vulnerabilities?severity=3plus"
          trend={d.sparks.criticalHigh}
        />
        <StatTile
          label="Past remediation SLA"
          value={formatNumber(m["vuln.sla_breached"])}
          sub={`of ${formatNumber(openTotal)} open findings`}
          tone={m["vuln.sla_breached"] > 0 ? "serious" : "good"}
          href="/vulnerabilities?sla=breached"
          trend={d.sparks.breached}
        />
        <StatTile
          label="Exploited in the wild"
          value={formatNumber(m["vuln.kev_open"])}
          sub="open findings on the CISA KEV list"
          tone={m["vuln.kev_open"] > 0 ? "critical" : "good"}
          href="/vulnerabilities?kev=1"
        />
        <StatTile
          label="New alerts"
          value={formatNumber(m["alerts.new"])}
          sub={`${d.highAlerts} high or critical · ${m["incidents.open"]} open incident${m["incidents.open"] === 1 ? "" : "s"}`}
          tone={d.highAlerts > 0 ? "serious" : m["alerts.new"] > 0 ? "warning" : "good"}
          href="/alerts"
        />
        <StatTile
          label="Microsoft Secure Score"
          value={d.scoreM365 ? `${pct(d.scoreM365.current, d.scoreM365.max)}%` : "–"}
          sub={
            d.scoreM365
              ? `${Math.round(d.scoreM365.current)} of ${Math.round(d.scoreM365.max)} points`
              : "No reading yet"
          }
          href="/identity?view=score"
          trend={d.sparks.m365}
        />
        <StatTile
          label="Defender for Cloud score"
          value={d.scoreAzure ? `${pct(d.scoreAzure.current, d.scoreAzure.max)}%` : "–"}
          sub={
            d.scoreAzure
              ? `${Math.round(d.scoreAzure.current)} of ${Math.round(d.scoreAzure.max)} points`
              : "No reading yet"
          }
          href="/assets?view=azure"
          trend={d.sparks.azure}
        />
        <StatTile
          label="MFA registered"
          value={mfaPct != null ? `${mfaPct}%` : "–"}
          sub={
            d.identity
              ? `${d.identity.users - d.identity.mfaRegistered} of ${d.identity.users} users without MFA`
              : "No reading yet"
          }
          tone={mfaPct == null ? undefined : mfaPct >= 99 ? "good" : "warning"}
          href="/identity?view=mfa"
        />
        <StatTile
          label="Overdue tasks"
          value={formatNumber(m["tasks.overdue"])}
          sub={`${d.dueToday} due today`}
          tone={m["tasks.overdue"] > 0 ? "warning" : "good"}
          href="/tasks"
        />
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card
          title="Critical and high vulnerabilities"
          description="Open findings per day, last 90 days"
          className="xl:col-span-2"
        >
          <TrendChart
            data={d.trend}
            series={[
              { key: "critical", label: "Critical", color: "var(--critical)" },
              { key: "high", label: "High", color: "var(--serious)" },
            ]}
          />
        </Card>

        <Card title="Open findings by severity" description={`${formatNumber(openTotal)} in total`}>
          <ul className="space-y-3">
            {severityBars.map((bar) => (
              <li key={bar.label}>
                <Link href={bar.href} className="group block">
                  <div className="mb-1 flex items-baseline justify-between text-sm">
                    <span className="group-hover:underline">{bar.label}</span>
                    <span className="tabular font-medium">{formatNumber(bar.value)}</span>
                  </div>
                  <div className="h-2.5 rounded-full bg-wash">
                    <div
                      className={`h-full rounded-full ${barColor[bar.tone]}`}
                      style={{ width: `${bar.value === 0 ? 0 : Math.max(2, (bar.value / maxBar) * 100)}%` }}
                    />
                  </div>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card title="Needs attention" description="Ordered by urgency" className="xl:col-span-2" flush>
          {d.attention.length === 0 ? (
            <EmptyState title="Nothing is waiting on you">
              No failing syncs, open incidents, unhandled high alerts or overdue work.
            </EmptyState>
          ) : (
            <ul>
              {d.attention.map((item, i) => (
                <li key={i} className="border-b border-line last:border-b-0">
                  <Link href={item.href} className="flex items-start gap-3 px-4 py-3 hover:bg-wash">
                    <span className="mt-1.5">
                      <ToneDot tone={item.tone} />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block text-sm font-medium">{item.title}</span>
                      <span className="block text-xs text-ink-2">{item.detail}</span>
                    </span>
                    <ChevronRight className="mt-1 size-4 shrink-0 text-muted" aria-hidden />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <div className="space-y-4">
          <Card title="Alerts received" description="Per day, last 14 days">
            <DayColumns data={d.alertDays} label="Alerts" />
          </Card>

          <Card
            title="Data sources"
            action={
              <Link href="/settings" className={`text-xs ${linkClass}`}>
                Manage
              </Link>
            }
            flush
          >
            <ul>
              {d.connectors.map((c) => (
                <li
                  key={c.id}
                  className="flex items-center justify-between gap-2 border-b border-line px-4 py-2 text-sm last:border-b-0"
                >
                  <span className="min-w-0 truncate">
                    {CONNECTOR_META[c.id as ConnectorId]?.name ?? c.id}
                  </span>
                  <span className="flex shrink-0 items-center gap-2">
                    <span className="text-xs text-muted">{relativeTime(c.lastSuccessAt)}</span>
                    {c.lastStatus === "error" ? (
                      <Badge tone="critical">Error</Badge>
                    ) : c.mode === "live" ? (
                      <Badge tone="good">Live</Badge>
                    ) : c.mode === "demo" ? (
                      <Badge tone="warning">Demo</Badge>
                    ) : (
                      <Badge>Off</Badge>
                    )}
                  </span>
                </li>
              ))}
            </ul>
          </Card>
        </div>
      </div>
    </>
  );
}
