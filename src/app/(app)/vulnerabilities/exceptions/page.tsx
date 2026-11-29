import Link from "next/link";
import { Badge, Card, EmptyState, PageHeader, SeverityBadge, Table, Td, Th } from "@/components/ui";
import { VulnTabs } from "@/components/vuln-bits";
import { DAY_MS, formatDate } from "@/lib/format";
import { getVulnTabCounts, listExceptions } from "@/server/data/vulns";

export const metadata = { title: "Exceptions" };

export default async function ExceptionsPage() {
  const [{ rows, now }, counts] = await Promise.all([listExceptions(), getVulnTabCounts()]);
  return (
    <>
      <PageHeader
        title="Exceptions"
        description="Vulnerabilities the organisation has agreed not to fix for now. Each has an approver and an expiry date, after which the SLA clock applies again."
      />
      <VulnTabs current="exceptions" counts={counts} />
      <Card flush>
        {rows.length === 0 ? (
          <EmptyState title="No exceptions recorded">
            Record one from a vulnerability’s page when a fix has to wait.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Vulnerability</Th>
                <Th>Severity</Th>
                <Th>Applies to</Th>
                <Th>Approved by</Th>
                <Th>State</Th>
                <Th>Reason</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((e) => {
                const live = e.revokedAt == null && e.expiresAt > now;
                return (
                  <tr key={e.id} className="hover:bg-wash">
                    <Td className="max-w-sm">
                      <Link href={`/vulnerabilities/${e.vulnerabilityId}`} className="font-medium hover:underline">
                        {e.vulnName}
                      </Link>
                    </Td>
                    <Td>
                      <SeverityBadge severity={e.severity} />
                    </Td>
                    <Td className="whitespace-nowrap">{e.assetName ?? "All affected assets"}</Td>
                    <Td className="whitespace-nowrap">
                      {e.approver}
                      <span className="block text-xs text-ink-2">{formatDate(e.createdAt)}</span>
                    </Td>
                    <Td>
                      {e.revokedAt != null ? (
                        <Badge>Revoked</Badge>
                      ) : live ? (
                        <Badge tone={e.expiresAt - now < 14 * DAY_MS ? "warning" : "accent"}>
                          Until {formatDate(e.expiresAt)}
                        </Badge>
                      ) : (
                        <Badge>Expired {formatDate(e.expiresAt)}</Badge>
                      )}
                    </Td>
                    <Td className="max-w-sm text-ink-2">{e.justification}</Td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
