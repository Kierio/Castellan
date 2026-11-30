import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { SupplierForm } from "@/components/register-forms";
import { Card, DefinitionList, PageHeader, ReadOnlyNote } from "@/components/ui";
import { formatDate, formatDateTime, titleCase } from "@/lib/format";
import { deleteSupplier } from "@/server/actions/registers";
import { requireUser } from "@/server/auth/guard";
import { getSupplier } from "@/server/data/registers";

export const metadata = { title: "Supplier" };

const BACK = { href: "/registers", label: "Suppliers" };

export default async function SupplierPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await requireUser();
  const isAdmin = user.role === "Admin";

  if (id === "new") {
    return (
      <>
        <PageHeader
          title="Add a supplier"
          description="Record who they are, what they can reach, and when you will next check on them."
          back={BACK}
        />
        <Card className="max-w-4xl">{isAdmin ? <SupplierForm /> : <ReadOnlyNote />}</Card>
      </>
    );
  }

  const supplier = await getSupplier(Number(id));
  if (!supplier) notFound();

  return (
    <>
      <PageHeader title={supplier.name} description={`Last updated ${formatDateTime(supplier.updatedAt)}`} back={BACK} />
      {isAdmin ? (
        <div className="max-w-4xl space-y-4">
          <Card>
            <SupplierForm supplier={supplier} />
          </Card>
          <Card title="Delete this supplier" description="Removes it from the register. The audit log keeps a record.">
            <ActionForm action={deleteSupplier}>
              <input type="hidden" name="id" value={supplier.id} />
              <SubmitButton variant="danger" confirm={`Delete ${supplier.name}? This cannot be undone.`}>
                Delete supplier
              </SubmitButton>
            </ActionForm>
          </Card>
        </div>
      ) : (
        <Card className="max-w-3xl">
          <DefinitionList
            items={[
              ["Provides", supplier.service],
              ["Criticality", titleCase(supplier.criticality)],
              ["Data or access", supplier.dataShared ?? "–"],
              ["Owner", supplier.owner],
              ["Contact", supplier.contact ?? "–"],
              ["Assurance held", supplier.assurance ?? "–"],
              ["Contract ends", formatDate(supplier.contractEnd)],
              ["Last reviewed", formatDate(supplier.lastReviewedAt)],
              ["Next review", formatDate(supplier.nextReviewAt)],
              ["Status", titleCase(supplier.status)],
              ["Notes", supplier.notes ?? "–"],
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
