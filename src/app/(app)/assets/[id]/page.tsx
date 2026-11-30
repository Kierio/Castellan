import Link from "next/link";
import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import {
  Badge,
  Card,
  DefinitionList,
  EmptyState,
  Field,
  PageHeader,
  SeverityBadge,
  Table,
  Td,
  Th,
  inputClass,
  linkClass,
  textareaClass,
} from "@/components/ui";
import { KevBadge, SlaBadge } from "@/components/vuln-bits";
import { SOURCE_LABEL } from "@/lib/connectors-meta";
import { formatDate, relativeTime, titleCase } from "@/lib/format";
import { updateAsset } from "@/server/actions/assets";
import { requireUser } from "@/server/auth/guard";
import { getAsset } from "@/server/data/assets";

export const metadata = { title: "Asset" };

export default async function AssetPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await requireUser();
  const data = await getAsset(Number(id));
  if (!data) notFound();
  const { asset, findings, alerts, scanner, now } = data;
  const sources: [string, string | null, Date | null][] = [
    [scanner, asset.tenableId ?? asset.qualysId, asset.tenableSeenAt ?? asset.qualysSeenAt],
    ["Defender", asset.defenderId, asset.defenderSeenAt],
    ["Auvik", asset.auvikId, asset.auvikSeenAt],
    ["Azure", asset.azureId, asset.azureSeenAt],
  ];

  return (
    <>
      <PageHeader
        title={asset.hostname}
        back={{ href: "/assets", label: "Assets" }}
        description={[titleCase(asset.type), asset.os, asset.ip].filter(Boolean).join(" · ")}
      />
      <div className="grid gap-4 xl:grid-cols-3">
        <div className="space-y-4 xl:col-span-2">
          <Card title="Open vulnerabilities" description={`${findings.length} on this asset`} flush>
            {findings.length === 0 ? (
              <EmptyState title="No open findings">
                {asset.tenableId || asset.qualysId
                  ? `${scanner} reports nothing open here.`
                  : `${scanner} does not cover this asset, so nothing is known.`}
              </EmptyState>
            ) : (
              <Table>
                <thead>
                  <tr>
                    <Th>Vulnerability</Th>
                    <Th>Severity</Th>
                    <Th>First seen</Th>
                    <Th>SLA</Th>
                  </tr>
                </thead>
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id} className="hover:bg-wash">
                      <Td className="max-w-lg">
                        <Link href={`/vulnerabilities/${f.vulnerabilityId}`} className="font-medium hover:underline">
                          {f.name}
                        </Link>
                        <span className="mt-0.5 flex items-center gap-1.5 text-xs text-ink-2">
                          {f.kev === 1 && <KevBadge />}
                          {f.port ? `${f.port}/${f.protocol}` : null}
                        </span>
                      </Td>
                      <Td>
                        <SeverityBadge severity={f.severity} />
                      </Td>
                      <Td className="whitespace-nowrap">{formatDate(f.firstSeen)}</Td>
                      <Td>
                        <SlaBadge dueAt={f.due} now={now} excepted={f.excepted === 1} />
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>

          <Card title="Recent alerts naming this asset" flush>
            {alerts.length === 0 ? (
              <p className="px-4 py-3 text-sm text-ink-2">None.</p>
            ) : (
              <ul>
                {alerts.map((a) => (
                  <li key={a.id} className="flex items-start justify-between gap-3 border-b border-line px-4 py-2.5 text-sm last:border-b-0">
                    <span className="min-w-0">
                      <Link href={`/alerts/${a.id}`} className={linkClass}>
                        {a.title}
                      </Link>
                      <span className="block text-xs text-ink-2">
                        {SOURCE_LABEL[a.source] ?? a.source} · {relativeTime(a.firstSeen)} · {titleCase(a.triage)}
                      </span>
                    </span>
                    <SeverityBadge severity={a.severity} />
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>

        <div className="space-y-4">
          <Card title="Seen by">
            <ul className="space-y-2 text-sm">
              {sources.map(([label, sourceId, seen]) => (
                <li key={label} className="flex items-center justify-between gap-2">
                  <span>{label}</span>
                  {sourceId ? (
                    <Badge tone="good">Seen {relativeTime(seen)}</Badge>
                  ) : (
                    <Badge>Not seen</Badge>
                  )}
                </li>
              ))}
            </ul>
          </Card>

          <Card title="Details">
            <DefinitionList
              items={[
                ["FQDN", asset.fqdn ?? "–"],
                ["IP address", asset.ip ?? "–"],
                ["MAC", asset.mac ?? "–"],
                ["Operating system", asset.os ?? "–"],
              ]}
            />
          </Card>

          <Card title="Your notes" description="Sync never overwrites these.">
            {user.role === "Admin" ? (
              <ActionForm action={updateAsset} className="space-y-3">
                <input type="hidden" name="id" value={asset.id} />
                <Field label="Business criticality" hint="Shown beside findings to help you prioritise.">
                  <select name="criticality" defaultValue={asset.criticality} className={inputClass}>
                    <option value="low">Low</option>
                    <option value="normal">Normal</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </Field>
                <Field label="Owner">
                  <input name="owner" maxLength={120} defaultValue={asset.owner ?? ""} className={inputClass} />
                </Field>
                <Field label="Notes">
                  <textarea name="notes" rows={3} defaultValue={asset.notes ?? ""} className={textareaClass} />
                </Field>
                <SubmitButton>Save</SubmitButton>
              </ActionForm>
            ) : (
              <DefinitionList
                items={[
                  ["Criticality", titleCase(asset.criticality)],
                  ["Owner", asset.owner ?? "–"],
                  ["Notes", asset.notes ?? "–"],
                ]}
              />
            )}
          </Card>
        </div>
      </div>
    </>
  );
}
