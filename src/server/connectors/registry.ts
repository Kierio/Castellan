import "server-only";
import type { ConnectorId } from "@/lib/connectors-meta";
import { auvik } from "./auvik";
import { azure } from "./azure";
import { defender } from "./defender";
import { entra } from "./entra";
import { jira } from "./jira";
import { kev } from "./kev";
import { qualys } from "./qualys";
import { teams } from "./teams";
import { tenable } from "./tenable";
import type { Connector } from "./types";

// Order matters on first start: the scanner before KEV so the flags have
// something to match, sources before Jira. Only one of the two scanners is
// enabled at a time (VULN_SCANNER); the other reports itself as off.
export const CONNECTORS: Connector[] = [tenable, qualys, kev, defender, azure, entra, auvik, jira, teams];

export function getConnector(id: string): Connector | undefined {
  return CONNECTORS.find((c) => c.id === (id as ConnectorId));
}
