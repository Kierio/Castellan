import Link from "next/link";
import { ExternalLink, Plus } from "lucide-react";
import { ActionForm, SubmitButton } from "@/components/action-form";
import {
  Badge,
  Card,
  EmptyState,
  LinkButton,
  PageHeader,
  ReadOnlyNote,
  TabLinks,
  Table,
  Td,
  Th,
  buttonClass,
  type Tone,
} from "@/components/ui";
import { formatDate, relativeDays, relativeTime, titleCase } from "@/lib/format";
import { one, type SearchParams } from "@/lib/page-types";
import { checkExpiryNow, markPolicyReviewed, markSupplierReviewed } from "@/server/actions/registers";
import { requireUser } from "@/server/auth/guard";
import { getRegisterCounts, listExpiryWatches, listPolicies, listSuppliers } from "@/server/data/registers";
import {
  EXPIRY_KIND_LABEL,
  POLICY_STATUS_LABEL,
  type ExpiryState,
  type PolicyStatus,
  type SupplierCriticality,
} from "@/server/domain/registers";

export const metadata = { title: "Registers" };

const CRITICALITY_TONE: Record<SupplierCriticality, Tone> = {
  low: "neutral",
  medium: "accent",
  high: "serious",
  critical: "critical",
};
const POLICY_TONE: Record<PolicyStatus, Tone> = { draft: "warning", approved: "good", retired: "neutral" };
const EXPIRY_TONE: Record<ExpiryState, Tone> = {
  expired: "critical",
  urgent: "serious",
  soon: "warning",
  ok: "good",
  unknown: "neutral",
};

const VIEWS = {
  suppliers: { add: "Add supplier", href: "/registers/suppliers/new" },
  policies: { add: "Add policy", href: "/registers/policies/new" },
  expiry: { add: "Add expiry date", href: "/registers/expiry/new" },
} as const;
type View = keyof typeof VIEWS;

function EditLink({ href }: { href: string }) {
  return (
    <Link href={href} className={buttonClass("ghost", "sm")}>
      Edit
    </Link>
  );
}

/** One line under the tabs saying how much needs attention. */
function Attention({ count, noun }: { count: number; noun: string }) {
  if (count === 0) return null;
  return (
    <p className="mb-3 text-sm">
      <Badge tone="warning">
        {count} {noun}
      </Badge>
    </p>
  );
}

export default async function RegistersPage({ searchParams }: { searchParams: SearchParams }) {
  const requested = one((await searchParams).view) ?? "suppliers";
  const view: View = requested in VIEWS ? (requested as View) : "suppliers";
  const user = await requireUser();
  const canEdit = user.role === "Admin";
  const counts = await getRegisterCounts();

  return (
    <>
      <PageHeader
        title="Registers"
        description="Suppliers, policies and expiry dates: the records no security tool keeps for you, each with a date that brings it back to your attention."
        actions={
          canEdit && (
            <LinkButton href={VIEWS[view].href} variant="primary">
              <Plus className="size-4" aria-hidden /> {VIEWS[view].add}
            </LinkButton>
          )
        }
      />
      <TabLinks
        current={view}
        tabs={[
          { key: "suppliers", label: "Suppliers", href: "/registers", count: counts.suppliers },
          { key: "policies", label: "Policies", href: "/registers?view=policies", count: counts.policies },
          { key: "expiry", label: "Expiry dates", href: "/registers?view=expiry", count: counts.expiry },
        ]}
      />
      {view === "policies" ? (
        <Policies canEdit={canEdit} />
      ) : view === "expiry" ? (
        <Expiry canEdit={canEdit} />
      ) : (
        <Suppliers canEdit={canEdit} />
      )}
      {!canEdit && (
        <div className="mt-3">
          <ReadOnlyNote />
        </div>
      )}
    </>
  );
}

async function Suppliers({ canEdit }: { canEdit: boolean }) {
  const { rows, attention, now } = await listSuppliers();
  const today = new Date(now);
  return (
    <>
      <Attention count={attention} noun={attention === 1 ? "supplier needs attention" : "suppliers need attention"} />
      <Card flush>
        {rows.length === 0 ? (
          <EmptyState title="No suppliers recorded">
            Start with the suppliers who hold your data or have access to your systems: the IT provider, payroll, cloud
            backup. Review each once a year.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Supplier</Th>
                <Th>Criticality</Th>
                <Th>Data or access</Th>
                <Th>Owner</Th>
                <Th>Contract ends</Th>
                <Th>Next review</Th>
                {canEdit && <Th />}
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <tr key={s.id}>
                  <Td>
                    <span className="font-medium">{s.name}</span>
                    <span className="block text-xs text-ink-2">{s.service}</span>
                    {s.assurance && <span className="block text-xs text-ink-2">Assurance: {s.assurance}</span>}
                    {s.status === "ended" && (
                      <span className="mt-0.5 block">
                        <Badge>Ended</Badge>
                      </span>
                    )}
                  </Td>
                  <Td>
                    <Badge tone={CRITICALITY_TONE[s.criticality]}>{titleCase(s.criticality)}</Badge>
                  </Td>
                  <Td className="max-w-xs text-ink-2">{s.dataShared ?? "–"}</Td>
                  <Td className="whitespace-nowrap">{s.owner}</Td>
                  <Td className="whitespace-nowrap">
                    {formatDate(s.contractEnd)}
                    {s.contract === "passed" && (
                      <span className="mt-0.5 block">
                        <Badge tone="serious">Date has passed</Badge>
                      </span>
                    )}
                    {s.contract === "soon" && (
                      <span className="mt-0.5 block">
                        <Badge tone="warning">Ends {relativeDays(s.contractEnd, today)}</Badge>
                      </span>
                    )}
                  </Td>
                  <Td className="whitespace-nowrap">
                    {s.reviewUnscheduled ? "Not scheduled" : formatDate(s.nextReviewAt)}
                    {s.reviewOverdue && (
                      <span className="mt-0.5 block">
                        <Badge tone="warning">Overdue</Badge>
                      </span>
                    )}
                    {s.lastReviewedAt && (
                      <span className="block text-xs text-ink-2">Last reviewed {formatDate(s.lastReviewedAt)}</span>
                    )}
                  </Td>
                  {canEdit && (
                    <Td>
                      <div className="flex flex-wrap items-start justify-end gap-1">
                        {s.status === "active" && (
                          <ActionForm action={markSupplierReviewed} className="flex flex-wrap justify-end">
                            <input type="hidden" name="id" value={s.id} />
                            <SubmitButton variant="secondary" size="sm">
                              Mark reviewed
                            </SubmitButton>
                          </ActionForm>
                        )}
                        <EditLink href={`/registers/suppliers/${s.id}`} />
                      </div>
                    </Td>
                  )}
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}

async function Policies({ canEdit }: { canEdit: boolean }) {
  const { rows, attention } = await listPolicies();
  return (
    <>
      <Attention count={attention} noun={attention === 1 ? "policy review is overdue" : "policy reviews are overdue"} />
      <Card flush>
        {rows.length === 0 ? (
          <EmptyState title="No policies recorded">
            List each security policy with its owner and review date. The documents stay where they are; this records
            that they exist, who approved them and when they are next due.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Policy</Th>
                <Th>Owner</Th>
                <Th>Status</Th>
                <Th>Approved</Th>
                <Th>Next review</Th>
                {canEdit && <Th />}
              </tr>
            </thead>
            <tbody>
              {rows.map((p) => (
                <tr key={p.id}>
                  <Td>
                    <span className="font-medium">{p.title}</span>
                    <span className="block text-xs text-ink-2">
                      {p.version ? `Version ${p.version}` : "No version recorded"}
                    </span>
                    {p.link &&
                      (/^https:\/\//i.test(p.link) ? (
                        <a href={p.link} target="_blank" rel="noopener noreferrer"
                          className="inline-flex items-center gap-1 text-xs text-accent-ink hover:underline">
                          Open document <ExternalLink className="size-3" aria-hidden />
                        </a>
                      ) : (
                        <span className="block break-all text-xs text-ink-2">{p.link}</span>
                      ))}
                  </Td>
                  <Td className="whitespace-nowrap">{p.owner}</Td>
                  <Td>
                    <Badge tone={POLICY_TONE[p.status]}>{POLICY_STATUS_LABEL[p.status]}</Badge>
                  </Td>
                  <Td className="whitespace-nowrap">{formatDate(p.approvedAt)}</Td>
                  <Td className="whitespace-nowrap">
                    {p.reviewUnscheduled ? "Not scheduled" : formatDate(p.nextReviewAt)}
                    {p.reviewOverdue && (
                      <span className="mt-0.5 block">
                        <Badge tone="warning">Overdue</Badge>
                      </span>
                    )}
                  </Td>
                  {canEdit && (
                    <Td>
                      <div className="flex flex-wrap items-start justify-end gap-1">
                        {p.status === "approved" && (
                          <ActionForm action={markPolicyReviewed} className="flex flex-wrap justify-end">
                            <input type="hidden" name="id" value={p.id} />
                            <SubmitButton variant="secondary" size="sm">
                              Mark reviewed
                            </SubmitButton>
                          </ActionForm>
                        )}
                        <EditLink href={`/registers/policies/${p.id}`} />
                      </div>
                    </Td>
                  )}
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}

function expiryLabel(state: ExpiryState, daysLeft: number | null): string {
  if (state === "unknown" || daysLeft == null) return "Date not known";
  if (state === "expired") {
    return daysLeft >= 0 ? "Expired today" : daysLeft === -1 ? "Expired yesterday" : `Expired ${-daysLeft} days ago`;
  }
  return daysLeft <= 0 ? "Expires today" : daysLeft === 1 ? "1 day left" : `${daysLeft} days left`;
}

async function Expiry({ canEdit }: { canEdit: boolean }) {
  const { rows, attention, now } = await listExpiryWatches();
  const today = new Date(now);
  return (
    <>
      <Attention
        count={attention}
        noun={attention === 1 ? "item expires within 30 days or has expired" : "items expire within 30 days or have expired"}
      />
      <Card flush>
        {rows.length === 0 ? (
          <EmptyState title="Nothing being tracked">
            Add the things that cause an outage when they lapse: TLS certificates, domain names, licences. For a
            certificate the app can read the date itself and check it daily.
          </EmptyState>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Item</Th>
                <Th>Expires</Th>
                <Th>Status</Th>
                <Th>Owner</Th>
                <Th>Checked</Th>
                {canEdit && <Th />}
              </tr>
            </thead>
            <tbody>
              {rows.map((w) => (
                <tr key={w.id}>
                  <Td>
                    <span className="font-medium">{w.name}</span>
                    <span className="block text-xs text-ink-2">
                      {EXPIRY_KIND_LABEL[w.kind]}
                      {w.host && ` · ${w.host}${w.port && w.port !== 443 ? `:${w.port}` : ""}`}
                    </span>
                    {w.issuer && <span className="block text-xs text-ink-2">Issued by {w.issuer}</span>}
                  </Td>
                  <Td className="whitespace-nowrap">{formatDate(w.expiresAt)}</Td>
                  <Td>
                    <Badge tone={EXPIRY_TONE[w.state]}>{expiryLabel(w.state, w.daysLeft)}</Badge>
                  </Td>
                  <Td className="whitespace-nowrap">{w.owner ?? "–"}</Td>
                  <Td>
                    {w.autoCheck ? (
                      <>
                        <span className="whitespace-nowrap">
                          {w.lastCheckedAt ? `Read ${relativeTime(w.lastCheckedAt, today)}` : "Not read yet"}
                        </span>
                        {w.lastError && (
                          <span className="mt-0.5 block">
                            <Badge tone="serious">Could not read: {w.lastError}</Badge>
                          </span>
                        )}
                      </>
                    ) : (
                      <span className="text-ink-2">Date typed by hand</span>
                    )}
                  </Td>
                  {canEdit && (
                    <Td>
                      <div className="flex flex-wrap items-start justify-end gap-1">
                        {w.autoCheck && (
                          <ActionForm action={checkExpiryNow} className="flex flex-wrap justify-end">
                            <input type="hidden" name="id" value={w.id} />
                            <SubmitButton variant="secondary" size="sm">
                              Check now
                            </SubmitButton>
                          </ActionForm>
                        )}
                        <EditLink href={`/registers/expiry/${w.id}`} />
                      </div>
                    </Td>
                  )}
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}
