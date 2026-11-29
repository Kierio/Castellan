import "server-only";
import type { ConnectorId } from "@/lib/connectors-meta";
import { auvik } from "./auvik";
import { azure } from "./azure";
import { defender } from "./defender";
import { entra } from "./entra";
import { jira } from "./jira";
import { kev } from "./kev";
import { teams } from "./teams";
import { tenable } from "./tenable";
import type { Connector } from "./types";

// Order matters on first start: Tenable before KEV so the flags have
// something to match, sources before Jira.
export const CONNECTORS: Connector[] = [tenable, kev, defender, azure, entra, auvik, jira, teams];

export function getConnector(id: string): Connector | undefined {
  return CONNECTORS.find((c) => c.id === (id as ConnectorId));
}
