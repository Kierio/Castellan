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
} from "@/components/ui";
import { CONNECTOR_META, type ConnectorId } from "@/lib/connectors-meta";
import { formatDateTime, relativeTime } from "@/lib/format";
import { one, pageNumber, type SearchParams } from "@/lib/page-types";
import {
  removeSamples,
  saveNotifyPrefs,
  saveSlaPolicy,
  syncNow,
  testConnector,
} from "@/server/actions/settings";
import { requireAdmin } from "@/server/auth/guard";
import {
  getAuditLog,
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
          { key: "policy", label: "SLA and notifications", href: "/settings?view=policy" },
          { key: "audit", label: "Audit log", href: "/settings?view=audit" },
          { key: "data", label: "Sample data", href: "/settings?view=data" },
        ]}
      />
      {view === "policy" ? (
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
  const { connectors, runs, authMode, baseUrl } = await getConnectorSettings();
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
                {s?.lastStatus === "error" ? (
                  <Badge tone="critical">Error</Badge>
                ) : c.configured ? (
                  <Badge tone="good">Live</Badge>
                ) : s?.mode === "off" ? (
                  <Badge>Off</Badge>
                ) : (
                  <Badge tone="warning">Demo data</Badge>
                )}
              </div>

              {s?.lastStatus === "error" && s.lastError && (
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
                {c.canSync && (
                  <ActionForm action={syncNow}>
                    <input type="hidden" name="id" value={c.id} />
                    <SubmitButton variant="secondary" size="sm">
                      Sync now
                    </SubmitButton>
                  </ActionForm>
                )}
                {c.configured && (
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
  const { sla, notify, notifications } = await getPolicySettings();
  const day = (name: keyof typeof sla, label: string, hint?: string) => (
    <Field label={label} hint={hint}>
      <input type="number" name={name} min={1} max={365} required defaultValue={sla[name]} className={inputClass} />
    </Field>
  );
  return (
    <div className="space-y-4">
      <Card
        title="Remediation SLA"
        description="Days allowed to fix a finding, counted from when Tenable first saw it. Changing these re-dates every open finding at once."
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
            <input type="checkbox" name="digest" defaultChecked={notify.digest} /> Post a summary each working morning
          </label>
          <SubmitButton>Save notification settings</SubmitButton>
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
