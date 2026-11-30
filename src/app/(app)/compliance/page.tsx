import Link from "next/link";
import { ChevronRight } from "lucide-react";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { ControlStatusBadge } from "@/components/compliance-bits";
import { Badge, Card, Meter, PageHeader, TabLinks, Table, Td, Th } from "@/components/ui";
import { one, type SearchParams } from "@/lib/page-types";
import { captureMeasureEvidence } from "@/server/actions/compliance";
import { requireUser } from "@/server/auth/guard";
import { getTopicMatrix, listFrameworks } from "@/server/data/compliance";

export const metadata = { title: "Compliance" };

export default async function CompliancePage({ searchParams }: { searchParams: SearchParams }) {
  const view = one((await searchParams).view) === "topics" ? "topics" : "frameworks";
  const user = await requireUser();

  return (
    <>
      <PageHeader
        title="Compliance"
        description="Track where you stand against each framework, who owns each control and where the evidence lives."
      />
      <TabLinks
        current={view}
        tabs={[
          { key: "frameworks", label: "Frameworks", href: "/compliance" },
          { key: "topics", label: "By topic", href: "/compliance?view=topics" },
        ]}
      />
      {view === "topics" ? <Topics /> : <Frameworks canEdit={user.role === "Admin"} />}
    </>
  );
}

async function Frameworks({ canEdit }: { canEdit: boolean }) {
  const frameworks = await listFrameworks();
  return (
    <>
      <div className="grid gap-4 md:grid-cols-2">
        {frameworks.map((fw) => (
          <Link
            key={fw.slug}
            href={`/compliance/${fw.slug}`}
            className="group rounded-lg border border-line bg-surface p-5 transition-colors hover:bg-wash"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <h2 className="text-base font-semibold">{fw.name}</h2>
                <p className="text-xs text-ink-2">{fw.version}</p>
              </div>
              <ChevronRight className="mt-1 size-4 shrink-0 text-muted" aria-hidden />
            </div>
            <div className="mt-4 flex items-end justify-between gap-3">
              <p className="text-3xl font-semibold tracking-tight">{fw.percent == null ? "–" : `${fw.percent}%`}</p>
              <p className="text-right text-xs text-ink-2">
                {fw.counts.implemented} in place · {fw.counts.partial} partly
                <br />
                {fw.counts.not_started} not started · {fw.counts.not_applicable} n/a
              </p>
            </div>
            <div className="mt-3">
              <Meter value={fw.percent ?? 0} label={`${fw.name} progress`} tone={fw.percent === 100 ? "good" : "accent"} />
            </div>
            {fw.drifting > 0 && (
              <p className="mt-3">
                <Badge tone="serious">
                  {fw.drifting} in place but {fw.drifting === 1 ? "its" : "their"} live measure is not met
                </Badge>
              </p>
            )}
            <p className="mt-3 text-xs text-ink-2">{fw.description}</p>
          </Link>
        ))}
      </div>
      <p className="mt-4 max-w-3xl text-xs text-muted">
        Progress counts a partly implemented control as half and leaves out controls marked not applicable. It is a
        working figure for you, not an audit result.
      </p>
      {canEdit && (
        <Card
          className="mt-4"
          title="Measure readings"
          description="Controls linked to a live measure get one reading a month in their evidence log. Use this to record this month's now."
        >
          <ActionForm action={captureMeasureEvidence}>
            <SubmitButton variant="secondary">Record this month&apos;s readings</SubmitButton>
          </ActionForm>
        </Card>
      )}
    </>
  );
}

async function Topics() {
  const { frameworks, topics } = await getTopicMatrix();
  return (
    <>
      <Card flush>
        <Table>
          <thead>
            <tr>
              <Th>Topic</Th>
              {frameworks.map((fw) => (
                <Th key={fw.slug}>{fw.name}</Th>
              ))}
            </tr>
          </thead>
          <tbody>
            {topics.map((topic) => (
              <tr key={topic.key ?? "none"}>
                <Td className="min-w-48">
                  <span className="font-medium">{topic.label}</span>
                  <span className="block text-xs text-ink-2">{topic.description}</span>
                </Td>
                {frameworks.map((fw) => {
                  const cell = topic.cells[fw.slug];
                  if (!cell || cell.total === 0 || !cell.weakest) {
                    return (
                      <Td key={fw.slug} className="text-muted">
                        –
                      </Td>
                    );
                  }
                  const label = `${cell.total} control${cell.total === 1 ? "" : "s"}`;
                  return (
                    <Td key={fw.slug} className="whitespace-nowrap">
                      {topic.key ? (
                        <Link
                          href={`/compliance/${fw.slug}?theme=${encodeURIComponent(topic.key)}`}
                          className="text-accent-ink underline-offset-2 hover:underline"
                        >
                          {label}
                        </Link>
                      ) : (
                        label
                      )}
                      <span className="mt-1 block">
                        <ControlStatusBadge status={cell.weakest} />
                      </span>
                      {cell.counts.implemented > 0 && cell.counts.implemented < cell.total && (
                        <span className="mt-0.5 block text-xs text-ink-2">{cell.counts.implemented} in place</span>
                      )}
                    </Td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </Table>
      </Card>
      <p className="mt-4 max-w-3xl text-xs text-muted">
        Each cell shows how many controls a framework has on the topic and the weakest status among them. Topics were
        suggested from each control&apos;s label and are yours to change on the control&apos;s page. They are a working
        aid for answering one requirement once, not an official mapping between the frameworks.
      </p>
    </>
  );
}
