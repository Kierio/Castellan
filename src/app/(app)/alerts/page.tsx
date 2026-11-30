import Link from "next/link";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { AlertBulkForm } from "@/components/alert-bulk-form";
import {
  Badge,
  Card,
  EmptyState,
  Field,
  PageHeader,
  Pagination,
  ReadOnlyNote,
  SeverityBadge,
  TabLinks,
  Table,
  Td,
  Th,
  buttonClass,
  inputClass,
  linkClass,
} from "@/components/ui";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { DAY_MS, dateInputValue, formatDate, relativeTime, titleCase } from "@/lib/format";
import { one, pageNumber, withParams, type SearchParams } from "@/lib/page-types";
import { SEVERITY_LABEL, toSeverity } from "@/lib/severity";
import { bulkTriageAlerts, createAlertRule, revokeAlertRule } from "@/server/actions/alerts";
import { requireUser } from "@/server/auth/guard";
import { getAlertTabCounts, listAlertGroups, listAlertRules, listAlerts, type AlertFilters } from "@/server/data/alerts";
import { RULE_DEFAULT_MAX_SEVERITY, RULE_MAX_DAYS } from "@/server/domain/alert-rules";

export const metadata = { title: "Alerts" };

type Params = Record<string, string | string[] | undefined>;

const sourceName = (source: string) => SOURCE_LABEL[source] ?? source;

export default async function AlertsPage({ searchParams }: { searchParams: SearchParams }) {
  const sp = await searchParams;
  const user = await requireUser();
  const canEdit = user.role === "Admin";
  const view = one(sp.view);
  const triage = one(sp.triage) ?? "new";
  const counts = await getAlertTabCounts();
  const current = view === "groups" || view === "rules" ? view : triage;
  const tabHref = (key: string) =>
    withParams("/alerts", sp, { triage: key === "new" ? undefined : key, page: undefined, view: undefined });

  return (
    <>
      <PageHeader
        title="Alerts"
        description="One queue for Defender XDR, Defender for Cloud, Entra ID and Auvik. Triage here; the original stays in its own portal."
      />
      <TabLinks
        current={current}
        tabs={[
          { key: "new", label: "New", href: tabHref("new"), count: counts.new },
          { key: "investigating", label: "Investigating", href: tabHref("investigating"), count: counts.investigating },
          { key: "closed", label: "Closed", href: tabHref("closed"), count: counts.closed },
          { key: "all", label: "All", href: tabHref("all") },
          { key: "groups", label: "By device or user", href: "/alerts?view=groups" },
          { key: "rules", label: "Rules", href: "/alerts?view=rules", count: counts.rules },
        ]}
      />
      {view === "groups" ? (
        <Groups />
      ) : view === "rules" ? (
        <Rules canEdit={canEdit} />
      ) : (
        <Queue sp={sp} canEdit={canEdit} />
      )}
    </>
  );
}

async function Queue({ sp, canEdit }: { sp: Params; canEdit: boolean }) {
  const filters: AlertFilters = {
    triage: one(sp.triage),
    source: one(sp.source),
    severity: one(sp.severity),
    q: one(sp.q),
    entity: one(sp.entity),
  };
  const page = pageNumber(sp.page);
  const { rows, total, pageCount, triage } = await listAlerts(filters, page);
  // Closed alerts are not offered for bulk changes: reopening is a per-alert decision.
  const selectable = canEdit && rows.some((a) => a.triage !== "closed");
  const filtered = Boolean(filters.q || filters.source || filters.severity || filters.entity);
  const unfilteredHref = withParams("/alerts", sp, {
    q: undefined,
    source: undefined,
    severity: undefined,
    entity: undefined,
    page: undefined,
  });

  const table = (
    <Table>
      <thead>
        <tr>
          {selectable && (
            <Th className="w-8">
              <span className="sr-only">Select</span>
            </Th>
          )}
          <Th>Alert</Th>
          <Th>Severity</Th>
          <Th>Source</Th>
          <Th>First seen</Th>
          <Th>Triage</Th>
        </tr>
      </thead>
      <tbody>
        {rows.map((a) => (
          <tr key={a.id} className="hover:bg-wash">
            {selectable && (
              <Td className="w-8 pr-0">
                {a.triage !== "closed" && (
                  <input type="checkbox" name="ids" value={a.id} aria-label={`Select: ${a.title}`} className="mt-1" />
                )}
              </Td>
            )}
            <Td className="max-w-lg">
              <Link href={`/alerts/${a.id}`} className="font-medium hover:underline">
                {a.title}
              </Link>
              <span className="block text-xs text-ink-2">{[a.entity, a.category].filter(Boolean).join(" · ") || "–"}</span>
            </Td>
            <Td>
              <SeverityBadge severity={a.severity} />
            </Td>
            <Td className="whitespace-nowrap">
              {sourceName(a.source)}
              {a.sourceStatus && <span className="block text-xs text-ink-2">{titleCase(a.sourceStatus)}</span>}
            </Td>
            <Td className="whitespace-nowrap">{relativeTime(a.firstSeen)}</Td>
            <Td>
              {a.triage === "new" ? (
                <Badge tone="accent">New</Badge>
              ) : a.triage === "investigating" ? (
                <Badge tone="warning">Investigating</Badge>
              ) : (
                <Badge>{a.resolution ? titleCase(a.resolution) : "Closed"}</Badge>
              )}
              <span className="mt-0.5 block text-xs text-ink-2">
                {a.incidentRef ? (
                  <Link href={`/incidents/${a.incidentId}`} className="hover:underline">
                    {a.incidentRef}
                  </Link>
                ) : a.ruleId != null ? (
                  "Closed by a rule"
                ) : (
                  a.assignee
                )}
              </span>
            </Td>
          </tr>
        ))}
      </tbody>
    </Table>
  );

  return (
    <>
      <form method="get" className="no-print mb-4 flex flex-wrap items-end gap-3">
        {triage !== "new" && <input type="hidden" name="triage" value={triage} />}
        {filters.entity && <input type="hidden" name="entity" value={filters.entity} />}
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-ink-2">Search</span>
          <input name="q" defaultValue={filters.q} placeholder="Title, device or user" className={`${inputClass} w-64`} />
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-ink-2">Source</span>
          <select name="source" defaultValue={filters.source ?? ""} className={`${inputClass} w-48`}>
            <option value="">All sources</option>
            <option value="defender">Defender XDR</option>
            <option value="azure">Defender for Cloud</option>
            <option value="entra">Entra ID</option>
            <option value="auvik">Auvik</option>
          </select>
        </label>
        <label className="flex h-9 items-center gap-2 text-sm">
          <input type="checkbox" name="severity" value="3plus" defaultChecked={filters.severity === "3plus"} /> High and
          critical only
        </label>
        <button type="submit" className={buttonClass("secondary")}>
          Apply
        </button>
        {(filters.q || filters.source || filters.severity) && (
          <Link href={withParams("/alerts", sp, { q: undefined, source: undefined, severity: undefined, page: undefined })} className={buttonClass("ghost")}>
            Clear
          </Link>
        )}
      </form>

      {filters.entity && (
        <p className="mb-4 flex flex-wrap items-center gap-2 rounded-md bg-wash px-3 py-2 text-sm">
          <span>
            Showing alerts about <strong className="font-medium">{filters.entity}</strong>, from every tool.
          </span>
          <Link href={withParams("/alerts", sp, { entity: undefined, page: undefined })} className={linkClass}>
            Show all devices and users
          </Link>
        </p>
      )}

      <Card flush>
        {rows.length === 0 ? (
          <EmptyState title={triage === "new" ? "The queue is clear" : "Nothing in this view"}>
            {!filtered ? (
              triage === "new" ? "No new alerts are waiting for triage." : "Try another tab."
            ) : (
              <>
                Try another tab or{" "}
                <Link href={unfilteredHref} className={linkClass}>
                  clear the filters
                </Link>
                .
              </>
            )}
          </EmptyState>
        ) : (
          <>
            {selectable ? <AlertBulkForm action={bulkTriageAlerts}>{table}</AlertBulkForm> : table}
            <Pagination page={page} pageCount={pageCount} total={total} hrefFor={(p) => withParams("/alerts", sp, { page: p })} />
          </>
        )}
      </Card>
      {!canEdit && rows.length > 0 && (
        <div className="mt-3">
          <ReadOnlyNote />
        </div>
      )}
    </>
  );
}

async function Groups() {
  const { groups, unnamed } = await listAlertGroups();
  return (
    <>
      <p className="mb-4 max-w-3xl text-sm text-ink-2">
        Open alerts grouped by the device or person they name. When two tools report the same event, the alerts land in
        the same group: open it, then link them to one incident from any of the alerts.
      </p>
      <Card flush>
        {groups.length === 0 ? (
          <EmptyState title="Nothing to group">No open alert names a device or a user.</EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Device or user</Th>
                <Th align="right">Open alerts</Th>
                <Th>Reported by</Th>
                <Th>Highest severity</Th>
                <Th>Latest</Th>
              </tr>
            </thead>
            <tbody>
              {groups.map((g) => (
                <tr key={g.key} className="hover:bg-wash">
                  <Td className="max-w-md">
                    <Link href={`/alerts?triage=all&entity=${encodeURIComponent(g.key)}`} className="font-medium hover:underline">
                      {g.entity}
                    </Link>
                    <span className="block text-xs text-ink-2">{g.key.includes("@") ? "User" : "Device"}</span>
                  </Td>
                  <Td align="right">
                    {g.total}
                    {g.fresh > 0 && <span className="block text-xs text-ink-2">{g.fresh} new</span>}
                  </Td>
                  <Td>
                    {g.sources.map(sourceName).join(", ")}
                    {g.sources.length > 1 && (
                      <span className="mt-0.5 block">
                        <Badge tone="accent">Seen by {g.sources.length} tools</Badge>
                      </span>
                    )}
                  </Td>
                  <Td>
                    <SeverityBadge severity={g.severity} />
                  </Td>
                  <Td className="whitespace-nowrap">{relativeTime(g.latest)}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
      {unnamed > 0 && (
        <p className="mt-3 text-xs text-ink-2">
          {unnamed} open {unnamed === 1 ? "alert names" : "alerts name"} no device or user and{" "}
          {unnamed === 1 ? "is" : "are"} not shown here.
        </p>
      )}
    </>
  );
}

const RULE_STATE: Record<"active" | "expired" | "revoked", { tone: "good" | "neutral" | "warning"; label: string }> = {
  active: { tone: "good", label: "Active" },
  expired: { tone: "warning", label: "Expired" },
  revoked: { tone: "neutral", label: "Revoked" },
};

async function Rules({ canEdit }: { canEdit: boolean }) {
  const { rules, now } = await listAlertRules();
  return (
    <div className="space-y-4">
      <p className="max-w-3xl text-sm text-ink-2">
        A rule closes matching alerts as benign when they arrive, so known noise does not reach the queue. Rules only
        touch alerts nobody has worked on, always expire, and leave High and Critical alerts alone unless you choose
        otherwise. Every alert a rule closes says which rule did it.
      </p>
      {canEdit && (
        <Card title="Add a rule" description="It is applied to the alerts already in the queue as soon as you save it.">
          <ActionForm action={createAlertRule} className="grid gap-3 md:grid-cols-2 xl:grid-cols-4 xl:items-start">
            <Field label="Name">
              <input name="name" required maxLength={120} className={inputClass} placeholder="Laptops going offline" />
            </Field>
            <Field label="Source">
              <select name="source" defaultValue="" className={inputClass}>
                <option value="">Any source</option>
                <option value="defender">Defender XDR</option>
                <option value="azure">Defender for Cloud</option>
                <option value="entra">Entra ID</option>
                <option value="auvik">Auvik</option>
              </select>
            </Field>
            <Field label="Title contains" hint="At least 3 characters. Upper and lower case are treated the same.">
              <input name="titleContains" required minLength={3} maxLength={200} className={inputClass} placeholder="Device offline" />
            </Field>
            <Field label="Device or user contains (optional)" hint="Leave empty to match any.">
              <input name="entityContains" maxLength={200} className={inputClass} placeholder="HL-LT-" />
            </Field>
            <Field label="Covers alerts up to">
              <select name="maxSeverity" defaultValue={RULE_DEFAULT_MAX_SEVERITY} className={inputClass}>
                <option value={1}>Low</option>
                <option value={2}>Medium</option>
                <option value={3}>High</option>
                <option value={4}>Critical</option>
              </select>
            </Field>
            <Field label="Expires" hint="At most one year ahead.">
              <input
                type="date"
                name="expiresAt"
                required
                defaultValue={dateInputValue(now + 90 * DAY_MS)}
                max={dateInputValue(now + RULE_MAX_DAYS * DAY_MS)}
                className={inputClass}
              />
            </Field>
            <Field label="Why this is safe to ignore" className="md:col-span-2">
              <input name="reason" required maxLength={500} className={inputClass} placeholder="Laptops leave the office network every evening" />
            </Field>
            <div className="md:col-span-2 xl:col-span-4">
              <SubmitButton>Save rule</SubmitButton>
            </div>
          </ActionForm>
        </Card>
      )}
      <Card flush>
        {rules.length === 0 ? (
          <EmptyState title="No rules yet">
            Add one here, or use &ldquo;Suppress alerts like this&rdquo; on an alert you keep closing.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Rule</Th>
                <Th>Matches</Th>
                <Th>State</Th>
                <Th>Expires</Th>
                <Th align="right">Alerts closed</Th>
                {canEdit && <Th />}
              </tr>
            </thead>
            <tbody>
              {rules.map((rule) => (
                <tr key={rule.id}>
                  <Td className="max-w-xs">
                    <span className="font-medium">{rule.name}</span>
                    <span className="block text-xs text-ink-2">{rule.reason}</span>
                    <span className="block text-xs text-muted">
                      Added {formatDate(rule.createdAt)} by {rule.createdBy}
                    </span>
                  </Td>
                  <Td className="max-w-xs text-xs">
                    <span className="block">{rule.source ? sourceName(rule.source) : "Any source"}</span>
                    <span className="block">Title contains &ldquo;{rule.titleContains}&rdquo;</span>
                    {rule.entityContains && <span className="block">Device or user contains &ldquo;{rule.entityContains}&rdquo;</span>}
                    <span className="block text-ink-2">Up to {SEVERITY_LABEL[toSeverity(rule.maxSeverity)]} severity</span>
                  </Td>
                  <Td>
                    <Badge tone={RULE_STATE[rule.state].tone}>{RULE_STATE[rule.state].label}</Badge>
                  </Td>
                  <Td className="whitespace-nowrap">
                    {formatDate(rule.expiresAt)}
                    {rule.revokedAt && <span className="block text-xs text-ink-2">Revoked {formatDate(rule.revokedAt)}</span>}
                  </Td>
                  <Td align="right">
                    {rule.matchCount}
                    {rule.lastMatchedAt && <span className="block text-xs text-ink-2">last {relativeTime(rule.lastMatchedAt, new Date(now))}</span>}
                  </Td>
                  {canEdit && (
                    <Td>
                      {rule.state === "active" && (
                        <ActionForm action={revokeAlertRule} quiet>
                          <input type="hidden" name="id" value={rule.id} />
                          <SubmitButton variant="ghost" size="sm" confirm={`Revoke "${rule.name}"? Matching alerts will reach the queue again.`}>
                            Revoke
                          </SubmitButton>
                        </ActionForm>
                      )}
                    </Td>
                  )}
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
      {!canEdit && <ReadOnlyNote />}
    </div>
  );
}
