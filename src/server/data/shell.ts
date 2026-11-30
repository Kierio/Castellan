import "server-only";
import { CONNECTOR_META, SOURCE_LABEL, type ConnectorId } from "@/lib/connectors-meta";
import { requireUser } from "@/server/auth/guard";
import { coverActive, getCover } from "@/server/cover";
import { getDb } from "@/server/db/client";
import { connectorState } from "@/server/db/schema";
import { computeMetrics } from "@/server/metrics";

/** What the app frame needs on every page: who you are, nav counts, data caveats. */
export async function getShellStatus() {
  const user = await requireUser();
  const states = getDb().select().from(connectorState).all();
  const metrics = computeMetrics(new Date());
  const label = (id: string) => SOURCE_LABEL[id] ?? CONNECTOR_META[id as ConnectorId]?.name ?? id;
  const cover = getCover();
  return {
    user,
    cover: coverActive(cover, new Date()) ? { deputy: cover.deputy, until: cover.until } : null,
    counts: {
      alerts: metrics["alerts.new"],
      breached: metrics["vuln.sla_breached"],
      tasks: metrics["tasks.overdue"],
      incidents: metrics["incidents.open"],
    },
    // Jira and Teams hold no figures of their own, so they are not "demo data".
    demoSources: states.filter((s) => s.mode === "demo").map((s) => label(s.id)),
    failingSources: states.filter((s) => s.lastStatus === "error").map((s) => label(s.id)),
  };
}
