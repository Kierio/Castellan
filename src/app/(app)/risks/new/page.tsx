import { RiskForm } from "@/components/risk-form";
import { Card, PageHeader, ReadOnlyNote } from "@/components/ui";
import { requireUser } from "@/server/auth/guard";

export const metadata = { title: "New risk" };

export default async function NewRiskPage() {
  const user = await requireUser();
  return (
    <>
      <PageHeader title="New risk" back={{ href: "/risks", label: "Risk register" }} />
      <Card className="max-w-4xl">{user.role === "Admin" ? <RiskForm /> : <ReadOnlyNote />}</Card>
    </>
  );
}
