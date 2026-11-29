import "server-only";
import { getDb } from "@/server/db/client";
import { notifications } from "@/server/db/schema";
import { getEnv } from "@/server/env";
import { httpJson } from "../http";
import type { Connector } from "../types";

const LABEL = "Teams";
// Hosts used by Power Automate "Teams webhook" workflow URLs. If Microsoft
// issues yours on another host, set TEAMS_WEBHOOK_HOST_ALLOW to that host.
const KNOWN_HOSTS = [".logic.azure.com", ".api.powerplatform.com"];

export type TeamsMessage = {
  kind: string;
  title: string;
  text: string;
  facts?: [string, string][];
  /** Path within this app, e.g. /alerts/12. */
  path?: string;
};

/** Adaptive Card wrapped the way Workflows webhooks expect. */
export function buildCard(message: TeamsMessage, baseUrl: string) {
  const body: Record<string, unknown>[] = [
    { type: "TextBlock", text: message.title, weight: "Bolder", size: "Medium", wrap: true },
    { type: "TextBlock", text: message.text, wrap: true },
  ];
  if (message.facts?.length) {
    body.push({ type: "FactSet", facts: message.facts.map(([title, value]) => ({ title, value })) });
  }
  return {
    type: "message",
    attachments: [
      {
        contentType: "application/vnd.microsoft.card.adaptive",
        contentUrl: null,
        content: {
          $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
          type: "AdaptiveCard",
          version: "1.4",
          body,
          actions: message.path
            ? [{ type: "Action.OpenUrl", title: "Open in SecAnalyst", url: `${baseUrl.replace(/\/$/, "")}${message.path}` }]
            : [],
        },
      },
    ],
  };
}

function allowHosts() {
  const extra = getEnv().TEAMS_WEBHOOK_HOST_ALLOW;
  return extra ? [...KNOWN_HOSTS, extra] : KNOWN_HOSTS;
}

async function post(message: TeamsMessage) {
  const env = getEnv();
  await httpJson(env.TEAMS_WEBHOOK_URL as string, {
    label: LABEL,
    allowHosts: allowHosts(),
    method: "POST",
    body: buildCard(message, env.APP_BASE_URL),
    retries: 1,
  });
}

/**
 * Send a notification and record it. With no webhook configured the message
 * is only logged, so you can see what would have been posted.
 */
export async function notify(message: TeamsMessage): Promise<boolean> {
  const configured = Boolean(getEnv().TEAMS_WEBHOOK_URL);
  let delivered = false;
  let error: string | null = configured ? null : "Teams is not connected; logged only.";
  if (configured) {
    try {
      await post(message);
      delivered = true;
    } catch (e) {
      error = e instanceof Error ? e.message : "Delivery failed.";
    }
  }
  getDb()
    .insert(notifications)
    .values({
      at: new Date(),
      kind: message.kind,
      title: message.title,
      body: [message.text, ...(message.facts ?? []).map(([k, v]) => `${k}: ${v}`)].join("\n"),
      url: message.path ?? null,
      delivered,
      error,
    })
    .run();
  return delivered;
}

export const teams: Connector = {
  id: "teams",
  intervalMinutes: 0,
  hasDemo: true,
  isConfigured: () => Boolean(getEnv().TEAMS_WEBHOOK_URL),
  async test() {
    await post({
      kind: "test",
      title: "SecAnalyst test message",
      text: "If you can read this, Teams notifications are working.",
    });
    return "Test message posted to the channel.";
  },
};
