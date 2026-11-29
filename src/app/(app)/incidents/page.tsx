import Link from "next/link";
import { ActionForm, SubmitButton } from "@/components/action-form";
import {
  Badge,
  Card,
  EmptyState,
  Field,
  PageHeader,
  SeverityBadge,
  Table,
  Td,
  Th,
  inputClass,
  textareaClass,
  type Tone,
} from "@/components/ui";
import { formatDate, titleCase } from "@/lib/format";
import { createIncident } from "@/server/actions/incidents";
import { requireUser } from "@/server/auth/guard";
import { listIncidents } from "@/server/data/incidents";

export const metadata = { title: "Incidents" };

const STATUS_TONE: Record<string, Tone> = {
  open: "critical",
  contained: "warning",
  resolved: "good",
  closed: "neutral",
};

export default async function IncidentsPage() {
  const user = await requireUser();
  const { incidents, playbooks } = await listIncidents();
  const playbookName = new Map(playbooks.map((p) => [p.slug, p.name]));

  return (
    <>
      <PageHeader
        title="Incidents"
        description="The record of each security incident: what happened, what was done and what was learned."
      />

      {user.role === "Admin" && (
        <Card className="mb-4">
          <details>
            <summary className="cursor-pointer text-sm font-medium text-accent-ink hover:underline">
              Open a new incident
            </summary>
            <ActionForm action={createIncident} className="mt-4 grid gap-3 md:grid-cols-[2fr_1fr_1fr]">
              <Field label="Title">
                <input name="title" required maxLength={200} className={inputClass} placeholder="What is happening" />
              </Field>
              <Field label="Playbook">
                <select name="type" className={inputClass}>
                  {playbooks.map((p) => (
                    <option key={p.slug} value={p.slug}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Severity">
                <select name="severity" defaultValue={3} className={inputClass}>
                  <option value={4}>Critical</option>
                  <option value={3}>High</option>
                  <option value={2}>Medium</option>
                  <option value={1}>Low</option>
                </select>
              </Field>
              <Field label="What is known so far" className="md:col-span-3">
                <textarea name="summary" rows={3} className={textareaClass} />
              </Field>
              <div>
                <SubmitButton>Open incident</SubmitButton>
              </div>
            </ActionForm>
          </details>
        </Card>
      )}

      <Card flush>
        {incidents.length === 0 ? (
          <EmptyState title="No incidents recorded">
            Open one from an alert, or with the form above when something is reported to you directly.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Incident</Th>
                <Th>Severity</Th>
                <Th>Status</Th>
                <Th>Lead</Th>
                <Th>Opened</Th>
                <Th>Closed</Th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((i) => (
                <tr key={i.id} className="hover:bg-wash">
                  <Td className="max-w-lg">
                    <Link href={`/incidents/${i.id}`} className="font-medium hover:underline">
                      {i.title}
                    </Link>
                    <span className="block text-xs text-ink-2">
                      {i.ref} · {playbookName.get(i.type) ?? titleCase(i.type)}
                    </span>
                  </Td>
                  <Td>
                    <SeverityBadge severity={i.severity} />
                  </Td>
                  <Td>
                    <Badge tone={STATUS_TONE[i.status]}>{titleCase(i.status)}</Badge>
                  </Td>
                  <Td className="whitespace-nowrap">{i.lead}</Td>
                  <Td className="whitespace-nowrap">{formatDate(i.openedAt)}</Td>
                  <Td className="whitespace-nowrap">{formatDate(i.closedAt)}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
