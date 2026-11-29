import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { RiskForm } from "@/components/risk-form";
import { Card, DefinitionList, PageHeader, ReadOnlyNote } from "@/components/ui";
import { formatDate, formatDateTime, titleCase } from "@/lib/format";
import { deleteRisk } from "@/server/actions/risks";
import { requireUser } from "@/server/auth/guard";
import { getRisk } from "@/server/data/risks";
import { RISK_LEVEL_LABEL, riskLevel, riskScore } from "@/server/domain/risk";

export const metadata = { title: "Risk" };

export default async function RiskPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await requireUser();
  const risk = await getRisk(Number(id));
  if (!risk) notFound();
  const inherent = riskScore(risk.likelihood, risk.impact);
  const residual = riskScore(risk.residualLikelihood, risk.residualImpact);

  return (
    <>
      <PageHeader
        title={`${risk.ref} · ${risk.title}`}
        description={`Last updated ${formatDateTime(risk.updatedAt)}${risk.isSample ? " · sample record" : ""}`}
        back={{ href: "/risks", label: "Risk register" }}
      />
      {user.role === "Admin" ? (
        <div className="max-w-4xl space-y-4">
          <Card>
            <RiskForm risk={risk} />
          </Card>
          <Card title="Delete this risk" description="Removes it from the register. The audit log keeps a record.">
            <ActionForm action={deleteRisk}>
              <input type="hidden" name="id" value={risk.id} />
              <SubmitButton variant="danger" confirm={`Delete ${risk.ref}? This cannot be undone.`}>
                Delete risk
              </SubmitButton>
            </ActionForm>
          </Card>
        </div>
      ) : (
        <Card className="max-w-3xl">
          <DefinitionList
            items={[
              ["Description", risk.description ?? "–"],
              ["Category", risk.category],
              ["Owner", risk.owner],
              ["Inherent", `${inherent} · ${RISK_LEVEL_LABEL[riskLevel(inherent)]}`],
              ["Residual", `${residual} · ${RISK_LEVEL_LABEL[riskLevel(residual)]}`],
              ["Treatment", titleCase(risk.treatment)],
              ["Plan", risk.treatmentPlan ?? "–"],
              ["Status", titleCase(risk.status)],
              ["Next review", formatDate(risk.reviewAt)],
            ]}
          />
          <div className="mt-4">
            <ReadOnlyNote />
          </div>
        </Card>
      )}
    </>
  );
}
