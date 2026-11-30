import { ActionForm, SubmitButton } from "@/components/action-form";
import {
  Badge,
  Card,
  EmptyState,
  Field,
  PageHeader,
  Pagination,
  TabLinks,
  Table,
  Td,
  Th,
  inputClass,
  textareaClass,
} from "@/components/ui";
import { CONNECTOR_META, isScannerId, SOURCE_LABEL, type ConnectorId } from "@/lib/connectors-meta";
import { formatDate, formatDateTime, relativeTime } from "@/lib/format";
import { one, pageNumber, type SearchParams } from "@/lib/page-types";
import {
  addOwnerRule,
  deleteOwnerRule,
  moveOwnerRule,
  removeSamples,
  saveAutoPolicy,
  saveCover,
  saveNotifyPrefs,
  saveSlaPolicy,
  syncNow,
  testConnector,
} from "@/server/actions/settings";
import { runAutomationNow } from "@/server/actions/vulns";
import { requireAdmin } from "@/server/auth/guard";
import {
  getAuditLog,
  getAutomationSettings,
  getConnectorSettings,
  getPolicySettings,
  getSampleCounts,
} from "@/server/data/settings";

export const metadata = { title: "Settings" };

export default async function SettingsPage({ searchParams }: { searchParams: SearchParams }) {
  const sp = await searchParams;
  await requireAdmin("settings");
  const view = one(sp.view) ?? "connectors";
  return (
    <>
      <PageHeader
        title="Settings"
        description="Connections to your tools, the rules the app applies, and the record of who changed what."
      />
      <TabLinks
        current={view}
        tabs={[
          { key: "connectors", label: "Connectors", href: "/settings" },
          { key: "automation", label: "Remediation rules", href: "/settings?view=automation" },
          { key: "policy", label: "SLA, notifications and cover", href: "/settings?view=policy" },
          { key: "audit", label: "Audit log", href: "/settings?view=audit" },
          { key: "data", label: "Sample data", href: "/settings?view=data" },
        ]}
      />
      {view === "automation" ? (
        <Automation />
      ) : view === "policy" ? (
        <Policy />
      ) : view === "audit" ? (
        <Audit page={pageNumber(sp.page)} />
      ) : view === "data" ? (
        <Samples />
      ) : (
        <Connectors />
      )}
    </>
  );
}

async function Connectors() {
  const { connectors, runs, authMode, baseUrl, scanner } = await getConnectorSettings();
  return (
    <div className="space-y-4">
      <p className="max-w-3xl text-sm text-ink-2">
        Credentials are read from the server&apos;s environment file, never entered here, so there is no web route by
        which a key could be changed or read. Add the variables listed for a connector, restart the service, then use
        Test connection. See <code className="font-mono text-xs">deploy/SETUP.md</code>.
      </p>

      <div className="grid gap-4 lg:grid-cols-2">
        {connectors.map((c) => {
          const s = c.state;
          return (
            <Card key={c.id}>
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <h2 className="text-sm font-semibold">{c.name}</h2>
                  <p className="text-xs text-ink-2">{c.purpose}</p>
                </div>
                {c.mode === "off" ? (
                  <Badge>Not in use</Badge>
                ) : s?.lastStatus === "error" ? (
                  <Badge tone="critical">Error</Badge>
                ) : c.mode === "live" ? (
                  <Badge tone="good">Live</Badge>
                ) : (
                  <Badge tone="warning">Demo data</Badge>
                )}
              </div>

              {c.mode === "off" && isScannerId(c.id) && (
                <p className="mt-3 rounded-md bg-wash px-2.5 py-1.5 text-xs text-ink-2">
                  {SOURCE_LABEL[scanner]} is the vulnerability scanner in use. To switch, set{" "}
                  <code className="font-mono">VULN_SCANNER={c.id}</code> on the server and restart. Remediation items,
                  exceptions and first-seen dates are carried across by CVE once the new scanner has synced.
                </p>
              )}

              {c.mode !== "off" && s?.lastStatus === "error" && s.lastError && (
                <p className="mt-3 rounded-md bg-critical-wash px-2.5 py-1.5 text-xs">{s.lastError}</p>
              )}

              <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1 text-xs">
                <dt className="text-ink-2">Last successful sync</dt>
                <dd>{c.canSync ? relativeTime(s?.lastSuccessAt) : "Not applicable"}</dd>
                <dt className="text-ink-2">Runs every</dt>
                <dd>
                  {c.canSync
                    ? c.intervalMinutes >= 60
                      ? `${c.intervalMinutes / 60} h`
                      : `${c.intervalMinutes} min`
                    : "On demand"}
                </dd>
                <dt className="text-ink-2">Environment variables</dt>
                <dd className="break-words font-mono text-[11px]">{c.envVars.join(", ")}</dd>
              </dl>

              <div className="mt-4 flex flex-wrap items-start gap-2">
                {c.canSync && c.mode !== "off" && (
                  <ActionForm action={syncNow}>
                    <input type="hidden" name="id" value={c.id} />
                    <SubmitButton variant="secondary" size="sm">
                      Sync now
                    </SubmitButton>
                  </ActionForm>
                )}
                {c.configured && c.mode !== "off" && (
                  <ActionForm action={testConnector}>
                    <input type="hidden" name="id" value={c.id} />
                    <SubmitButton variant="secondary" size="sm">
                      Test connection
                    </SubmitButton>
                  </ActionForm>
                )}
              </div>
            </Card>
          );
        })}
      </div>

      <Card title="Sign-in" description="How people authenticate to this app.">
        <p className="text-sm">
          {authMode === "entra" ? (
            <>
              Microsoft Entra ID. Redirect URI: <code className="font-mono text-xs">{baseUrl.replace(/\/$/, "")}/auth/callback</code>
            </>
          ) : (
            <>
              <Badge tone="warning">Development stub user</Badge> No real sign-in is in force. This mode is refused in a
              production build, which requires <code className="font-mono text-xs">AUTH_MODE=entra</code>.
            </>
          )}
        </p>
      </Card>

      <Card title="Recent sync runs" flush>
        {runs.length === 0 ? (
          <EmptyState title="No sync has run yet" />
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Connector</Th>
                <Th>Started</Th>
                <Th>Mode</Th>
                <Th>Result</Th>
                <Th>Detail</Th>
                <Th>Started by</Th>
              </tr>
            </thead>
            <tbody>
              {runs.map((run) => (
                <tr key={run.id}>
                  <Td className="whitespace-nowrap">{CONNECTOR_META[run.connector as ConnectorId]?.name ?? run.connector}</Td>
                  <Td className="whitespace-nowrap">{formatDateTime(run.startedAt)}</Td>
                  <Td>{run.mode === "demo" ? "Demo" : "Live"}</Td>
                  <Td>
                    {run.status === "ok" ? (
                      <Badge tone="good">OK</Badge>
                    ) : run.status === "error" ? (
                      <Badge tone="critical">Failed</Badge>
                    ) : (
                      <Badge tone="accent">Running</Badge>
                    )}
                  </Td>
                  <Td className="max-w-md break-words font-mono text-[11px] text-ink-2">{run.error ?? run.summary ?? "–"}</Td>
                  <Td className="whitespace-nowrap">{run.actor}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}

async function Policy() {
  const { sla, notify, notifications, cover, coverActive, coverWebhook } = await getPolicySettings();
  const day = (name: keyof typeof sla, label: string, hint?: string) => (
    <Field label={label} hint={hint}>
      <input type="number" name={name} min={1} max={365} required defaultValue={sla[name]} className={inputClass} />
    </Field>
  );
  return (
    <div className="space-y-4">
      <Card
        title="Remediation SLA"
        description="Days allowed to fix a finding, counted from when the scanner first saw it. Changing these re-dates every open finding at once."
        className="max-w-3xl"
      >
        <ActionForm action={saveSlaPolicy} className="space-y-4">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            {day("critical", "Critical")}
            {day("high", "High")}
            {day("medium", "Medium")}
            {day("low", "Low")}
            {day("kev", "Exploited (KEV)")}
          </div>
          <p className="text-xs text-ink-2">
            A vulnerability on the CISA KEV list uses the KEV window if that is shorter than its severity window. Cyber
            Essentials expects critical and high-risk updates within 14 days.
          </p>
          <SubmitButton>Save SLA policy</SubmitButton>
        </ActionForm>
      </Card>

      <Card title="Teams notifications" className="max-w-3xl">
        <ActionForm action={saveNotifyPrefs} className="space-y-3">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" name="alerts" defaultChecked={notify.alerts} /> Post new alerts as they arrive
          </label>
          <Field label="Minimum severity to post" className="max-w-xs">
            <select name="minSeverity" defaultValue={notify.minSeverity} className={inputClass}>
              <option value={4}>Critical only</option>
              <option value={3}>High and critical</option>
              <option value={2}>Medium and above</option>
            </select>
          </Field>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" name="breaches" defaultChecked={notify.breaches} /> Post when a vulnerability goes past
            its remediation deadline
          </label>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" name="connectors" defaultChecked={notify.connectors} /> Post when a data source stops
            syncing, and when it recovers
          </label>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" name="digest" defaultChecked={notify.digest} /> Post a summary each working morning
          </label>
          <SubmitButton>Save notification settings</SubmitButton>
        </ActionForm>
      </Card>

      <Card
        title="Cover while you are away"
        description="Names a deputy. While cover is on, every Teams message is addressed to them and points at the Cover page, which lists what needs attention and what you have told them to do."
        className="max-w-3xl"
        action={coverActive ? <Badge tone="accent">On now</Badge> : cover.enabled ? <Badge>Scheduled or ended</Badge> : <Badge>Off</Badge>}
      >
        <ActionForm action={saveCover} className="space-y-3">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" name="enabled" defaultChecked={cover.enabled} /> Cover is arranged
          </label>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="Who is covering">
              <input name="deputy" maxLength={120} defaultValue={cover.deputy} className={inputClass} placeholder="Name" />
            </Field>
            <Field label="First day" hint="Blank starts now.">
              <input type="date" name="from" defaultValue={cover.from ?? ""} className={inputClass} />
            </Field>
            <Field label="Last day" hint="Cover ends itself after this.">
              <input type="date" name="until" defaultValue={cover.until ?? ""} className={inputClass} />
            </Field>
          </div>
          <Field
            label="What they should do, and who to call"
            hint="Shown on the Cover page. Say what can wait for your return and what cannot."
          >
            <textarea name="guidance" rows={5} maxLength={4000} defaultValue={cover.guidance} className={textareaClass} />
          </Field>
          <p className="text-xs text-ink-2">
            {coverWebhook
              ? "A cover webhook is configured, so messages also go to that chat or channel while cover is on."
              : "Messages go to the usual channel. To copy them to the deputy's own chat or channel, set TEAMS_COVER_WEBHOOK_URL on the server."}{" "}
            A deputy with the Viewer role can read everything; they need the Admin role in Entra to triage alerts or open
            incidents.
          </p>
          <SubmitButton>Save cover</SubmitButton>
        </ActionForm>
      </Card>

      <Card title="Notification log" description="The last 25 messages, and whether Teams accepted them." flush>
        {notifications.length === 0 ? (
          <EmptyState title="Nothing sent yet" />
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>When</Th>
                <Th>Message</Th>
                <Th>Delivery</Th>
              </tr>
            </thead>
            <tbody>
              {notifications.map((n) => (
                <tr key={n.id}>
                  <Td className="whitespace-nowrap">{formatDateTime(n.at)}</Td>
                  <Td className="max-w-xl">
                    <span className="font-medium">{n.title}</span>
                    <span className="block whitespace-pre-wrap text-xs text-ink-2">{n.body}</span>
                  </Td>
                  <Td>
                    {n.delivered ? <Badge tone="good">Delivered</Badge> : <Badge tone="warning">Not delivered</Badge>}
                    {n.error && <span className="mt-1 block max-w-xs text-xs text-ink-2">{n.error}</span>}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}

async function Audit({ page }: { page: number }) {
  const { rows, total, pageCount } = await getAuditLog(page);
  return (
    <Card flush>
      {rows.length === 0 ? (
        <EmptyState title="Nothing recorded yet" />
      ) : (
        <>
          <Table>
            <thead>
              <tr>
                <Th>When</Th>
                <Th>Who</Th>
                <Th>Action</Th>
                <Th>Target</Th>
                <Th>Detail</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.id}>
                  <Td className="whitespace-nowrap">{formatDateTime(row.at)}</Td>
                  <Td className="whitespace-nowrap">{row.actor}</Td>
                  <Td className="whitespace-nowrap font-mono text-xs">{row.action}</Td>
                  <Td className="max-w-xs break-words">{row.target ?? "–"}</Td>
                  <Td className="max-w-sm break-words font-mono text-[11px] text-ink-2">{row.detail ?? "–"}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
          <Pagination page={page} pageCount={pageCount} total={total} hrefFor={(p) => `/settings?view=audit&page=${p}`} />
        </>
      )}
    </Card>
  );
}

async function Samples() {
  const counts = await getSampleCounts();
  const total = counts.risks + counts.incidents;
  return (
    <Card
      title="Sample records"
      description="Starter risks and one example incident, there to show how the pages work."
      className="max-w-3xl"
    >
      <p className="text-sm">
        {total === 0
          ? "There are no sample records left."
          : `${counts.risks} sample risk${counts.risks === 1 ? "" : "s"} and ${counts.incidents} sample incident${counts.incidents === 1 ? "" : "s"} are still in the app.`}
      </p>
      <p className="mt-2 text-sm text-ink-2">
        The sample risks are realistic for an organisation of this size, so you may prefer to edit them into your real
        register. Editing a sample keeps it marked as a sample until removed here. Demo data from unconnected tools is
        separate: it disappears on its own when that tool is connected.
      </p>
      {total > 0 && (
        <ActionForm action={removeSamples} className="mt-4">
          <SubmitButton variant="danger" confirm="Remove every sample risk and incident? This cannot be undone.">
            Remove sample records
          </SubmitButton>
        </ActionForm>
      )}
    </Card>
  );
}

const RULE_FIELD_LABEL = { product: "Product is", hostname: "Device name is", asset_type: "Device type is" } as const;

async function Automation() {
  const { policy, preview, rules, jiraLive } = await getAutomationSettings();
  return (
    <div className="space-y-4">
      <Card
        title="Raise remediation items automatically"
        description="After each scanner sync the app can raise the item, pick the owner and open the Jira issue itself, so you only handle exceptions and overdue work."
        className="max-w-3xl"
        action={policy.enabled ? <Badge tone="good">On</Badge> : <Badge>Off</Badge>}
      >
        <ActionForm action={saveAutoPolicy} className="space-y-3">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" name="enabled" defaultChecked={policy.enabled} /> Raise items without being asked
          </label>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" name="kev" defaultChecked={policy.kev} /> For anything known to be exploited in the wild
            (CISA KEV)
          </label>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="And by severity">
              <select name="minSeverity" defaultValue={policy.minSeverity} className={inputClass}>
                <option value={4}>Critical</option>
                <option value={3}>High and critical</option>
                <option value={0}>Not by severity</option>
              </select>
            </Field>
            <Field label="Owner when no rule matches">
              <input name="defaultOwner" required maxLength={120} defaultValue={policy.defaultOwner} className={inputClass} />
            </Field>
            <Field label="Most items raised per sync" hint="Stops a first sync flooding Jira; the rest follow next time.">
              <input type="number" name="maxPerRun" min={1} max={50} required defaultValue={policy.maxPerRun} className={inputClass} />
            </Field>
            <Field label="Remind this many days before the deadline" hint="A comment on the Jira issue, and another if the deadline passes.">
              <input type="number" name="remindDays" min={1} max={14} required defaultValue={policy.remindDays} className={inputClass} />
            </Field>
          </div>
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" name="jira" defaultChecked={policy.jira} className="mt-1" />
            <span>
              Raise a Jira issue with each automatic item
              {!jiraLive && (
                <span className="block text-xs text-ink-2">Jira is not connected, so placeholder keys are attached instead.</span>
              )}
            </span>
          </label>
          <p className="rounded-md bg-wash px-3 py-2 text-sm">
            {preview.items === 0
              ? "With these settings as saved, nothing is waiting to be raised."
              : `With these settings as saved, ${preview.items} item${preview.items === 1 ? "" : "s"} covering ${preview.vulnerabilities} vulnerabilit${preview.vulnerabilities === 1 ? "y" : "ies"} would be raised${policy.enabled ? " at the next sync" : " if this were switched on"}.`}{" "}
            Vulnerabilities fixed by the same product update share one item.
          </p>
          <SubmitButton>Save</SubmitButton>
        </ActionForm>
        <ActionForm action={runAutomationNow} className="mt-3 border-t border-line pt-3">
          <SubmitButton variant="secondary" size="sm">
            Run now
          </SubmitButton>
          <p className="mt-1 text-xs text-ink-2">
            Applies the rules without waiting for a sync. Whether or not automatic raising is on, every run also adds
            newly found vulnerabilities to the item for their product, closes items the scanner confirms as fixed, and
            sends due reminders.
          </p>
        </ActionForm>
      </Card>

      <Card
        title="Who owns what"
        description="Checked from the top; the first rule that matches decides the owner. A product rule matches when the item covers that product. A device rule matches when at least half the affected devices fit."
        flush
      >
        {rules.length === 0 ? (
          <EmptyState title="No rules yet">
            Without rules, automatic items go to the default owner above and manual ones ask you to type one.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Order</Th>
                <Th>When</Th>
                <Th>Owner</Th>
                <Th>Jira assignee</Th>
                <Th>Added</Th>
                <Th />
              </tr>
            </thead>
            <tbody>
              {rules.map((rule, index) => (
                <tr key={rule.id}>
                  <Td>{index + 1}</Td>
                  <Td>
                    {RULE_FIELD_LABEL[rule.field]} <span className="font-mono text-xs">{rule.pattern}</span>
                  </Td>
                  <Td>{rule.owner}</Td>
                  <Td className="font-mono text-xs">{rule.jiraAccountId ?? "–"}</Td>
                  <Td className="whitespace-nowrap text-ink-2">
                    {formatDate(rule.createdAt)} · {rule.createdBy}
                  </Td>
                  <Td>
                    <span className="flex flex-wrap justify-end gap-1">
                      {(["up", "down"] as const).map((direction) => (
                        <ActionForm key={direction} action={moveOwnerRule} quiet>
                          <input type="hidden" name="id" value={rule.id} />
                          <input type="hidden" name="direction" value={direction} />
                          <SubmitButton variant="ghost" size="sm">
                            {direction === "up" ? "Up" : "Down"}
                          </SubmitButton>
                        </ActionForm>
                      ))}
                      <ActionForm action={deleteOwnerRule} quiet>
                        <input type="hidden" name="id" value={rule.id} />
                        <SubmitButton variant="ghost" size="sm" confirm="Remove this rule?">
                          Remove
                        </SubmitButton>
                      </ActionForm>
                    </span>
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>

      <Card title="Add a rule" className="max-w-3xl">
        <ActionForm action={addOwnerRule} className="grid gap-3 sm:grid-cols-2">
          <Field label="When">
            <select name="field" defaultValue="asset_type" className={inputClass}>
              <option value="asset_type">Device type is</option>
              <option value="hostname">Device name is</option>
              <option value="product">Product is</option>
            </select>
          </Field>
          <Field
            label="Value"
            hint="Type: workstation, server, network, cloud, printer, mobile or other. Names and products: * stands for anything, e.g. HL-SQL* or *chrome*."
          >
            <input name="pattern" required maxLength={120} className={inputClass} />
          </Field>
          <Field label="Owner" hint="The person or team named on the item.">
            <input name="owner" required maxLength={120} className={inputClass} placeholder="e.g. IT Infrastructure" />
          </Field>
          <Field label="Jira account ID (optional)" hint="Assigns the issue. Find it in the person's Jira profile URL.">
            <input name="jiraAccountId" maxLength={128} className={inputClass} />
          </Field>
          <div className="sm:col-span-2">
            <SubmitButton>Add rule</SubmitButton>
          </div>
        </ActionForm>
      </Card>
    </div>
  );
}
