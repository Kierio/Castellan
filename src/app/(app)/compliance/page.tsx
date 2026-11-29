import Link from "next/link";
import { ChevronRight } from "lucide-react";
import { Meter, PageHeader } from "@/components/ui";
import { listFrameworks } from "@/server/data/compliance";

export const metadata = { title: "Compliance" };

export default async function CompliancePage() {
  const frameworks = await listFrameworks();
  return (
    <>
      <PageHeader
        title="Compliance"
        description="Track where you stand against each framework, who owns each control and where the evidence lives."
      />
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
            <p className="mt-3 text-xs text-ink-2">{fw.description}</p>
          </Link>
        ))}
      </div>
      <p className="mt-4 max-w-3xl text-xs text-muted">
        Progress counts a partly implemented control as half and leaves out controls marked not applicable. It is a
        working figure for you, not an audit result.
      </p>
    </>
  );
}
