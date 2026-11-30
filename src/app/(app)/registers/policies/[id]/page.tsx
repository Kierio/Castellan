import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { PolicyForm } from "@/components/register-forms";
import { Card, DefinitionList, PageHeader, ReadOnlyNote } from "@/components/ui";
import { formatDate, formatDateTime } from "@/lib/format";
import { deletePolicy } from "@/server/actions/registers";
import { requireUser } from "@/server/auth/guard";
import { getPolicy } from "@/server/data/registers";
import { POLICY_STATUS_LABEL } from "@/server/domain/registers";

export const metadata = { title: "Policy" };

const BACK = { href: "/registers?view=policies", label: "Policies" };

export default async function PolicyPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await requireUser();
  const isAdmin = user.role === "Admin";

  if (id === "new") {
    return (
      <>
        <PageHeader
          title="Add a policy"
          description="The document stays where it is. This records that it exists, who owns it and when it is next due for review."
          back={BACK}
        />
        <Card className="max-w-4xl">{isAdmin ? <PolicyForm /> : <ReadOnlyNote />}</Card>
      </>
    );
  }

  const policy = await getPolicy(Number(id));
  if (!policy) notFound();

  return (
    <>
      <PageHeader title={policy.title} description={`Last updated ${formatDateTime(policy.updatedAt)}`} back={BACK} />
      {isAdmin ? (
        <div className="max-w-4xl space-y-4">
          <Card>
            <PolicyForm policy={policy} />
          </Card>
          <Card
            title="Delete this policy"
            description="Removes the entry from the register, not the document. To keep the history, set the status to Retired instead."
          >
            <ActionForm action={deletePolicy}>
              <input type="hidden" name="id" value={policy.id} />
              <SubmitButton variant="danger" confirm={`Delete the entry for ${policy.title}? This cannot be undone.`}>
                Delete policy
              </SubmitButton>
            </ActionForm>
          </Card>
        </div>
      ) : (
        <Card className="max-w-3xl">
          <DefinitionList
            items={[
              ["Owner", policy.owner],
              ["Version", policy.version ?? "–"],
              ["Status", POLICY_STATUS_LABEL[policy.status]],
              ["Approved", formatDate(policy.approvedAt)],
              ["Next review", formatDate(policy.nextReviewAt)],
              ["Where it lives", policy.link ?? "–"],
              ["Notes", policy.notes ?? "–"],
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
