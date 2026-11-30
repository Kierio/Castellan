import { notFound } from "next/navigation";
import { ActionForm, SubmitButton } from "@/components/action-form";
import { ExpiryForm } from "@/components/register-forms";
import { Card, DefinitionList, PageHeader, ReadOnlyNote } from "@/components/ui";
import { formatDate, formatDateTime } from "@/lib/format";
import { deleteExpiryWatch } from "@/server/actions/registers";
import { requireUser } from "@/server/auth/guard";
import { getExpiryWatch } from "@/server/data/registers";
import { EXPIRY_KIND_LABEL } from "@/server/domain/registers";

export const metadata = { title: "Expiry date" };

const BACK = { href: "/registers?view=expiry", label: "Expiry dates" };

export default async function ExpiryPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const user = await requireUser();
  const isAdmin = user.role === "Admin";

  if (id === "new") {
    return (
      <>
        <PageHeader
          title="Add an expiry date"
          description="You get a Teams message 30 days before, 7 days before, and when it lapses."
          back={BACK}
        />
        <Card className="max-w-4xl">{isAdmin ? <ExpiryForm /> : <ReadOnlyNote />}</Card>
      </>
    );
  }

  const item = await getExpiryWatch(Number(id));
  if (!item) notFound();

  const read: [string, React.ReactNode][] = item.autoCheck
    ? [
        ["Expires", formatDate(item.expiresAt)],
        ["Issued by", item.issuer ?? "–"],
        ["Issued to", item.subject ?? "–"],
        ["Last read", formatDateTime(item.lastCheckedAt)],
        ["Last result", item.lastError ? `Could not read: ${item.lastError}` : item.lastCheckedAt ? "Read successfully" : "–"],
      ]
    : [];

  return (
    <>
      <PageHeader title={item.name} description={EXPIRY_KIND_LABEL[item.kind]} back={BACK} />
      {isAdmin ? (
        <div className="max-w-4xl space-y-4">
          {item.autoCheck && (
            <Card title="Read from the certificate" description="Updated once a day, or with “Check now” on the list.">
              <DefinitionList items={read} />
            </Card>
          )}
          <Card>
            <ExpiryForm item={item} />
          </Card>
          <Card title="Stop tracking this" description="Removes it from the register. You will get no more warnings about it.">
            <ActionForm action={deleteExpiryWatch}>
              <input type="hidden" name="id" value={item.id} />
              <SubmitButton variant="danger" confirm={`Stop tracking ${item.name}? This cannot be undone.`}>
                Delete item
              </SubmitButton>
            </ActionForm>
          </Card>
        </div>
      ) : (
        <Card className="max-w-3xl">
          <DefinitionList
            items={[
              ["Type", EXPIRY_KIND_LABEL[item.kind]],
              ...(item.autoCheck ? read : ([["Expires", formatDate(item.expiresAt)]] as [string, React.ReactNode][])),
              ["Host", item.host ? `${item.host}${item.port ? `:${item.port}` : ""}` : "–"],
              ["Owner", item.owner ?? "–"],
              ["Notes", item.notes ?? "–"],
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
