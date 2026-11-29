import Link from "next/link";
import { Plus } from "lucide-react";
import {
  Badge,
  Card,
  EmptyState,
  LinkButton,
  PageHeader,
  TabLinks,
  Table,
  Td,
  Th,
  linkClass,
  type Tone,
} from "@/components/ui";
import { cn } from "@/lib/cn";
import { formatDate, titleCase } from "@/lib/format";
import { one, type SearchParams } from "@/lib/page-types";
import { requireUser } from "@/server/auth/guard";
import { listRisks } from "@/server/data/risks";
import {
  IMPACT_LABELS,
  LIKELIHOOD_LABELS,
  RISK_LEVEL_LABEL,
  riskLevel,
  riskScore,
  type RiskLevel,
} from "@/server/domain/risk";

export const metadata = { title: "Risks" };

const LEVEL_TONE: Record<RiskLevel, Tone> = {
  low: "neutral",
  medium: "warning",
  high: "serious",
  critical: "critical",
};
const LEVEL_CELL: Record<RiskLevel, string> = {
  low: "bg-wash",
  medium: "bg-warning-wash",
  high: "bg-serious-wash",
  critical: "bg-critical-wash",
};

function ScoreBadge({ likelihood, impact }: { likelihood: number; impact: number }) {
  const score = riskScore(likelihood, impact);
  const level = riskLevel(score);
  return (
    <Badge tone={LEVEL_TONE[level]}>
      {score} · {RISK_LEVEL_LABEL[level]}
    </Badge>
  );
}

export default async function RisksPage({ searchParams }: { searchParams: SearchParams }) {
  const sp = await searchParams;
  const user = await requireUser();
  const basis = one(sp.basis) === "inherent" ? "inherent" : "residual";
  const status = one(sp.status);
  const risks = await listRisks({ status });

  const cell = (l: number, i: number) =>
    risks.filter((r) =>
      basis === "inherent"
        ? r.likelihood === l && r.impact === i
        : r.residualLikelihood === l && r.residualImpact === i,
    );

  return (
    <>
      <PageHeader
        title="Risk register"
        description="Security risks scored on a 5×5 matrix, before and after controls."
        actions={
          user.role === "Admin" && (
            <LinkButton href="/risks/new" variant="primary">
              <Plus className="size-4" aria-hidden /> New risk
            </LinkButton>
          )
        }
      />

      <TabLinks
        current={status ?? "active"}
        tabs={[
          { key: "active", label: "Active", href: "/risks" },
          { key: "accepted", label: "Accepted", href: "/risks?status=accepted" },
          { key: "closed", label: "Closed", href: "/risks?status=closed" },
          { key: "all", label: "All", href: "/risks?status=all" },
        ]}
      />

      <div className="grid gap-4 xl:grid-cols-[minmax(0,420px)_minmax(0,1fr)]">
        <Card
          title="Heat map"
          description={basis === "inherent" ? "Inherent scores, before controls" : "Residual scores, with controls"}
          action={
            <Link
              href={basis === "inherent" ? "/risks" : "/risks?basis=inherent"}
              className={`text-xs ${linkClass}`}
            >
              Show {basis === "inherent" ? "residual" : "inherent"}
            </Link>
          }
        >
          <div className="grid grid-cols-[auto_repeat(5,minmax(0,1fr))] gap-1 text-xs">
            {[5, 4, 3, 2, 1].map((l) => (
              <div key={l} className="contents">
                <div className="flex items-center pr-2 text-right text-ink-2" title={LIKELIHOOD_LABELS[l - 1]}>
                  {LIKELIHOOD_LABELS[l - 1]}
                </div>
                {[1, 2, 3, 4, 5].map((i) => {
                  const here = cell(l, i);
                  const level = riskLevel(l * i);
                  return (
                    <div
                      key={i}
                      className={cn("flex aspect-square items-center justify-center rounded-md", LEVEL_CELL[level])}
                      title={`${LIKELIHOOD_LABELS[l - 1]} × ${IMPACT_LABELS[i - 1]} (${RISK_LEVEL_LABEL[level]}): ${
                        here.length ? here.map((r) => r.ref).join(", ") : "no risks"
                      }`}
                    >
                      {here.length > 0 && <span className="tabular text-base font-semibold">{here.length}</span>}
                    </div>
                  );
                })}
              </div>
            ))}
            <div />
            {IMPACT_LABELS.map((label) => (
              <div key={label} className="truncate pt-1 text-center text-ink-2" title={label}>
                {label}
              </div>
            ))}
          </div>
          <p className="mt-3 text-xs text-ink-2">
            Likelihood runs up the side, impact along the bottom. Each number is how many risks sit in that cell.
          </p>
          <ul className="mt-2 flex flex-wrap gap-2">
            {(["low", "medium", "high", "critical"] as RiskLevel[]).map((level) => (
              <li key={level}>
                <Badge tone={LEVEL_TONE[level]}>{RISK_LEVEL_LABEL[level]}</Badge>
              </li>
            ))}
          </ul>
        </Card>

        <Card flush>
          {risks.length === 0 ? (
            <EmptyState title="No risks in this view">Add the first one with “New risk”.</EmptyState>
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Risk</Th>
                  <Th>Owner</Th>
                  <Th>Inherent</Th>
                  <Th>Residual</Th>
                  <Th>Status</Th>
                  <Th>Review</Th>
                </tr>
              </thead>
              <tbody>
                {risks.map((r) => {
                  const overdue = r.reviewOverdue;
                  return (
                    <tr key={r.id} className="hover:bg-wash">
                      <Td>
                        <Link href={`/risks/${r.id}`} className="block">
                          <span className="font-medium">{r.title}</span>
                          <span className="block text-xs text-ink-2">
                            {r.ref} · {r.category}
                            {r.isSample && " · sample"}
                          </span>
                        </Link>
                      </Td>
                      <Td className="whitespace-nowrap">{r.owner}</Td>
                      <Td>
                        <ScoreBadge likelihood={r.likelihood} impact={r.impact} />
                      </Td>
                      <Td>
                        <ScoreBadge likelihood={r.residualLikelihood} impact={r.residualImpact} />
                      </Td>
                      <Td className="whitespace-nowrap">
                        {titleCase(r.status)}
                        <span className="block text-xs text-ink-2">{titleCase(r.treatment)}</span>
                      </Td>
                      <Td className="whitespace-nowrap">
                        {formatDate(r.reviewAt)}
                        {overdue && (
                          <span className="mt-0.5 block">
                            <Badge tone="warning">Overdue</Badge>
                          </span>
                        )}
                      </Td>
                    </tr>
                  );
                })}
              </tbody>
            </Table>
          )}
        </Card>
      </div>
    </>
  );
}
