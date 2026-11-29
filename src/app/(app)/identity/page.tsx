import Link from "next/link";
import { ExternalLink } from "lucide-react";
import {
  Badge,
  Card,
  EmptyState,
  PageHeader,
  SeverityBadge,
  StatTile,
  TabLinks,
  Table,
  Td,
  Th,
} from "@/components/ui";
import { relativeTime, titleCase } from "@/lib/format";
import { one, type SearchParams } from "@/lib/page-types";
import { getIdentity } from "@/server/data/identity";

export const metadata = { title: "Identity" };

export default async function IdentityPage({ searchParams }: { searchParams: SearchParams }) {
  const view = one((await searchParams).view) ?? "mfa";
  const d = await getIdentity();
  const r = d.reading;
  const mfaPct = r && r.users > 0 ? Math.round((r.mfaRegistered / r.users) * 100) : null;
  const adminsWithoutMfa = d.mfaGaps.filter((g) => g.detail.isAdmin).length;
  const globalAdmins = r?.globalAdmins ?? 0;

  return (
    <>
      <PageHeader
        title="Identity"
        description="Account hygiene from Entra ID, plus the Microsoft Secure Score actions that would improve it."
      />

      <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatTile
          label="MFA registered"
          value={mfaPct != null ? `${mfaPct}%` : "–"}
          sub={r ? `${r.users - r.mfaRegistered} of ${r.users} users without MFA` : "No reading yet"}
          tone={mfaPct == null ? undefined : mfaPct >= 99 ? "good" : "warning"}
        />
        <StatTile
          label="Admins without MFA"
          value={adminsWithoutMfa}
          sub="accounts holding an admin role"
          tone={adminsWithoutMfa > 0 ? "critical" : "good"}
        />
        <StatTile
          label="Global Administrators"
          value={r ? globalAdmins : "–"}
          sub="Microsoft recommends two to four"
          tone={!r ? undefined : globalAdmins >= 2 && globalAdmins <= 4 ? "good" : "warning"}
        />
        <StatTile
          label="Risky users"
          value={r && !r.riskLicensed ? "n/a" : d.riskyUsers.length}
          sub={r && !r.riskLicensed ? "Needs Entra ID P2" : "flagged by Identity Protection"}
          tone={d.riskyUsers.length > 0 ? "serious" : r?.riskLicensed ? "good" : undefined}
        />
      </div>

      <TabLinks
        current={view}
        tabs={[
          { key: "mfa", label: "MFA gaps", href: "/identity", count: d.mfaGaps.length },
          { key: "roles", label: "Privileged roles", href: "/identity?view=roles", count: d.roles.length },
          { key: "risky", label: "Risky users", href: "/identity?view=risky", count: d.riskyUsers.length },
          { key: "score", label: "Secure Score actions", href: "/identity?view=score", count: d.scoreActions.length },
        ]}
      />

      {view === "roles" ? (
        <Card flush>
          {d.roles.length === 0 ? (
            <EmptyState title="No role assignments found" />
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Principal</Th>
                  <Th>Role</Th>
                  <Th>Type</Th>
                  <Th>First seen</Th>
                </tr>
              </thead>
              <tbody>
                {d.roles.map((role) => (
                  <tr key={role.id}>
                    <Td>
                      <span className="font-medium">{role.title}</span>
                      <span className="block text-xs text-ink-2">{role.resource ?? "–"}</span>
                    </Td>
                    <Td>
                      {role.detail.role === "Global Administrator" ? (
                        <Badge tone="serious">{role.detail.role}</Badge>
                      ) : (
                        role.detail.role
                      )}
                    </Td>
                    <Td>
                      {role.detail.principalType === "servicePrincipal" ? (
                        <Badge tone="warning">Application</Badge>
                      ) : (
                        titleCase(role.detail.principalType ?? "user")
                      )}
                    </Td>
                    <Td className="whitespace-nowrap">{relativeTime(role.firstSeen)}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      ) : view === "risky" ? (
        <Card flush>
          {r && !r.riskLicensed ? (
            <EmptyState title="Not available on this tenant">
              Risky user detection needs Entra ID P2. Everything else on this page works without it.
            </EmptyState>
          ) : d.riskyUsers.length === 0 ? (
            <EmptyState title="No risky users">Identity Protection has nobody flagged at the moment.</EmptyState>
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>User</Th>
                  <Th>Risk</Th>
                  <Th>State</Th>
                  <Th>Updated</Th>
                </tr>
              </thead>
              <tbody>
                {d.riskyUsers.map((u) => (
                  <tr key={u.id} className="hover:bg-wash">
                    <Td>
                      <Link href={`/alerts/${u.id}`} className="font-medium hover:underline">
                        {u.title.replace(/^Risky user: /, "")}
                      </Link>
                      <span className="block text-xs text-ink-2">{u.entity}</span>
                    </Td>
                    <Td>
                      <SeverityBadge severity={u.severity} />
                    </Td>
                    <Td>{u.sourceStatus ? titleCase(u.sourceStatus) : "–"}</Td>
                    <Td className="whitespace-nowrap">{relativeTime(u.lastUpdated)}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      ) : view === "score" ? (
        <Card
          title="Improvement actions"
          description={
            d.score
              ? `Secure Score is ${Math.round(d.score.current)} of ${Math.round(d.score.max)}. Actions are ordered by points still to gain.`
              : "Ordered by points still to gain."
          }
          flush
        >
          {d.scoreActions.length === 0 ? (
            <EmptyState title="No outstanding actions" />
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Action</Th>
                  <Th>Area</Th>
                  <Th align="right">Points to gain</Th>
                  <Th>Effort</Th>
                  <Th>User impact</Th>
                  <Th />
                </tr>
              </thead>
              <tbody>
                {d.scoreActions.map((a) => (
                  <tr key={a.id}>
                    <Td className="max-w-lg font-medium">{a.title}</Td>
                    <Td>{a.resource ?? "–"}</Td>
                    <Td align="right">{a.detail.points ?? "–"}</Td>
                    <Td>{a.detail.cost ?? "–"}</Td>
                    <Td>{a.detail.userImpact ?? "–"}</Td>
                    <Td>
                      {a.url && /^https:\/\//i.test(a.url) && (
                        <a href={a.url} target="_blank" rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 whitespace-nowrap text-xs text-accent-ink hover:underline">
                          Open <ExternalLink className="size-3" aria-hidden />
                        </a>
                      )}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      ) : (
        <Card flush>
          {d.mfaGaps.length === 0 ? (
            <EmptyState title="Everyone has MFA registered" />
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>User</Th>
                  <Th>Priority</Th>
                  <Th>First seen without MFA</Th>
                </tr>
              </thead>
              <tbody>
                {d.mfaGaps.map((g) => (
                  <tr key={g.id}>
                    <Td>
                      <span className="font-medium">{g.title}</span>
                      <span className="block text-xs text-ink-2">{g.resource}</span>
                    </Td>
                    <Td>{g.detail.isAdmin ? <Badge tone="critical">Admin account</Badge> : <Badge tone="warning">Standard user</Badge>}</Td>
                    <Td className="whitespace-nowrap">{relativeTime(g.firstSeen)}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      )}
    </>
  );
}
