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
import { formatDate, relativeTime, titleCase } from "@/lib/format";
import { one, type SearchParams } from "@/lib/page-types";
import { getIdentity } from "@/server/data/identity";

export const metadata = { title: "Identity" };

/** "Never signed in", or the date with how long ago it was. */
function LastSignIn({ at, days }: { at?: number | null; days?: number | null }) {
  if (at == null) return <>Never signed in</>;
  return (
    <>
      {formatDate(at)}
      {days != null && <span className="block text-xs text-ink-2">{days} days ago</span>}
    </>
  );
}

/** Shown in place of a table when Entra will not let the app read a section. */
function Unavailable({ available, needs }: { available: boolean | undefined; needs: string }) {
  return available === false ? (
    <EmptyState title="Not available on this tenant">
      {needs} Everything else on this page works without it. See deploy/SETUP.md.
    </EmptyState>
  ) : (
    <EmptyState title="No reading yet">This fills in after the next Entra ID sync.</EmptyState>
  );
}

export default async function IdentityPage({ searchParams }: { searchParams: SearchParams }) {
  const view = one((await searchParams).view) ?? "mfa";
  const d = await getIdentity();
  const r = d.reading;
  const mfaPct = r && r.users > 0 ? Math.round((r.mfaRegistered / r.users) * 100) : null;
  const adminsWithoutMfa = d.mfaGaps.filter((g) => g.detail.isAdmin).length;
  const globalAdmins = r?.globalAdmins ?? 0;
  const signIns = r?.signInDataAvailable;
  const apps = r?.appDataAvailable;
  const stalePrivileged = d.staleUsers.filter((u) => u.detail.privileged).length;
  const guestsInactive = d.guests.filter((g) => g.severity >= 2).length;
  const credsUrgent = d.appCredentials.filter((c) => (c.detail.daysLeft ?? 0) <= 7).length;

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
        <StatTile
          label="Inactive accounts"
          value={signIns ? d.staleUsers.length : signIns === false ? "n/a" : "–"}
          sub={
            signIns
              ? stalePrivileged > 0
                ? `${stalePrivileged} with an admin role · no sign-in for 90 days`
                : "enabled, no sign-in for 90 days"
              : signIns === false
                ? "Needs sign-in activity (Entra ID P1)"
                : "No reading yet"
          }
          tone={!signIns ? undefined : stalePrivileged > 0 ? "serious" : d.staleUsers.length > 0 ? "warning" : "good"}
          href="/identity?view=inactive"
        />
        <StatTile
          label="Guests"
          value={signIns ? d.guests.length : signIns === false ? "n/a" : "–"}
          sub={
            signIns
              ? `${guestsInactive} inactive for 90 days or more`
              : signIns === false
                ? "Needs sign-in activity (Entra ID P1)"
                : "No reading yet"
          }
          tone={!signIns ? undefined : guestsInactive > 0 ? "warning" : "good"}
          href="/identity?view=guests"
        />
        <StatTile
          label="App secrets and certificates"
          value={apps ? d.appCredentials.length : apps === false ? "n/a" : "–"}
          sub={
            apps
              ? "expiring within 30 days, or expired"
              : apps === false
                ? "Needs Application.Read.All"
                : "No reading yet"
          }
          tone={!apps ? undefined : credsUrgent > 0 ? "serious" : d.appCredentials.length > 0 ? "warning" : "good"}
          href="/identity?view=apps"
        />
      </div>

      <TabLinks
        current={view}
        tabs={[
          { key: "mfa", label: "MFA gaps", href: "/identity", count: d.mfaGaps.length },
          { key: "roles", label: "Privileged roles", href: "/identity?view=roles", count: d.roles.length },
          { key: "risky", label: "Risky users", href: "/identity?view=risky", count: d.riskyUsers.length },
          { key: "inactive", label: "Inactive accounts", href: "/identity?view=inactive", count: d.staleUsers.length },
          { key: "guests", label: "Guests", href: "/identity?view=guests", count: d.guests.length },
          { key: "apps", label: "App secrets", href: "/identity?view=apps", count: d.appCredentials.length },
          { key: "score", label: "Secure Score actions", href: "/identity?view=score", count: d.scoreActions.length },
        ]}
      />

      {view === "inactive" ? (
        <Card
          title="Enabled accounts nobody is using"
          description="No sign-in for 90 days, or never used a month after the account was created. SecAnalyst has no HR feed, so it cannot know who has left: an enabled account that has gone quiet is the usual sign. Confirm with the person's manager, then disable it. Emergency access accounts also appear here and should stay enabled."
          flush
        >
          {!signIns ? (
            <Unavailable
              available={signIns}
              needs="Reading sign-in activity needs the User.Read.All permission and Entra ID P1."
            />
          ) : d.staleUsers.length === 0 ? (
            <EmptyState title="No inactive accounts">Every enabled account has signed in within the last 90 days.</EmptyState>
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Account</Th>
                  <Th>Priority</Th>
                  <Th>Last sign-in</Th>
                  <Th>Created</Th>
                </tr>
              </thead>
              <tbody>
                {d.staleUsers.map((u) => (
                  <tr key={u.id}>
                    <Td>
                      <span className="font-medium">{u.title}</span>
                      <span className="block text-xs text-ink-2">{u.resource ?? "–"}</span>
                    </Td>
                    <Td>
                      {u.detail.privileged ? (
                        <Badge tone="serious">Holds an admin role</Badge>
                      ) : (
                        <Badge tone="warning">Standard user</Badge>
                      )}
                    </Td>
                    <Td className="whitespace-nowrap">
                      <LastSignIn at={u.detail.lastSignIn} days={u.detail.daysInactive} />
                    </Td>
                    <Td className="whitespace-nowrap">{u.detail.created ? formatDate(u.detail.created) : "–"}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      ) : view === "guests" ? (
        <Card
          title="Guest accounts"
          description="People from outside the organisation who can sign in to your tenant. Remove guests who no longer need access, starting with the inactive ones."
          flush
        >
          {!signIns ? (
            <Unavailable
              available={signIns}
              needs="Listing guests with their sign-in activity needs the User.Read.All permission and Entra ID P1."
            />
          ) : d.guests.length === 0 ? (
            <EmptyState title="No guest accounts" />
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Guest</Th>
                  <Th>Status</Th>
                  <Th>Last sign-in</Th>
                  <Th>Invited</Th>
                </tr>
              </thead>
              <tbody>
                {d.guests.map((g) => (
                  <tr key={g.id}>
                    <Td>
                      <span className="font-medium">{g.title}</span>
                      <span className="block text-xs text-ink-2">{g.resource ?? "–"}</span>
                    </Td>
                    <Td>
                      {g.severity >= 2 ? <Badge tone="warning">Inactive</Badge> : <Badge tone="good">Active</Badge>}
                      {g.detail.state === "PendingAcceptance" && (
                        <span className="mt-0.5 block text-xs text-ink-2">Invitation not accepted</span>
                      )}
                    </Td>
                    <Td className="whitespace-nowrap">
                      <LastSignIn at={g.detail.lastSignIn} days={g.detail.daysInactive} />
                    </Td>
                    <Td className="whitespace-nowrap">{g.detail.created ? formatDate(g.detail.created) : "–"}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      ) : view === "apps" ? (
        <Card
          title="App secrets and certificates"
          description="Credentials on app registrations that expire within 30 days, or expired in the last year. An expired credential stops the integration that uses it. Only the key ID and the first characters Entra reports are shown; the app never sees a secret."
          flush
        >
          {!apps ? (
            <Unavailable available={apps} needs="Reading app registrations needs the Application.Read.All permission." />
          ) : d.appCredentials.length === 0 ? (
            <EmptyState title="Nothing expiring">No app secret or certificate expires in the next 30 days.</EmptyState>
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Application</Th>
                  <Th>Credential</Th>
                  <Th>Expires</Th>
                  <Th>Status</Th>
                </tr>
              </thead>
              <tbody>
                {d.appCredentials.map((c) => {
                  const days = c.detail.daysLeft ?? 0;
                  return (
                    <tr key={c.id}>
                      <Td>
                        <span className="font-medium">{c.title}</span>
                        <span className="block text-xs text-ink-2">App ID {c.resource ?? "–"}</span>
                      </Td>
                      <Td>
                        {c.detail.credentialType === "certificate" ? "Certificate" : "Client secret"}
                        <span className="block text-xs text-ink-2">
                          Key ID {c.detail.keyId ?? "–"}
                          {c.detail.hint && ` · starts ${c.detail.hint}`}
                        </span>
                      </Td>
                      <Td className="whitespace-nowrap">{formatDate(c.detail.expiresAt)}</Td>
                      <Td>
                        {days <= 0 ? (
                          <Badge tone="critical">{days === 0 ? "Expires today" : `Expired ${-days} days ago`}</Badge>
                        ) : (
                          <Badge tone={days <= 7 ? "serious" : "warning"}>
                            {days === 1 ? "1 day left" : `${days} days left`}
                          </Badge>
                        )}
                      </Td>
                    </tr>
                  );
                })}
              </tbody>
            </Table>
          )}
        </Card>
      ) : view === "roles" ? (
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
