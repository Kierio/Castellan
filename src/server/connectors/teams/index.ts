import "server-only";
import { coverActive, getCover, type CoverSettings } from "@/server/cover";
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

async function post(message: TeamsMessage, webhookUrl: string) {
  await httpJson(webhookUrl, {
    label: LABEL,
    allowHosts: allowHosts(),
    method: "POST",
    body: buildCard(message, getEnv().APP_BASE_URL),
    retries: 1,
  });
}

/** While cover mode is on, address the message to the deputy and point them at the cover page. */
export function forCover(message: TeamsMessage, cover: CoverSettings, now: Date): TeamsMessage {
  if (!coverActive(cover, now)) return message;
  return {
    ...message,
    title: `For ${cover.deputy} (covering): ${message.title}`,
    facts: [...(message.facts ?? []), ["What to do", "Open SecAnalyst and choose Cover for the steps and who to call."]],
  };
}

/**
 * Send a notification and record it. With no webhook configured the message
 * is only logged, so you can see what would have been posted. In cover mode
 * it also goes to the cover webhook, if one is set.
 */
export async function notify(input: TeamsMessage): Promise<boolean> {
  const env = getEnv();
  const now = new Date();
  const cover = getCover();
  const message = forCover(input, cover, now);
  const targets = [
    env.TEAMS_WEBHOOK_URL,
    coverActive(cover, now) ? env.TEAMS_COVER_WEBHOOK_URL : undefined,
  ].filter((url): url is string => Boolean(url));

  let delivered = false;
  let error: string | null = targets.length > 0 ? null : "Teams is not connected; logged only.";
  for (const url of targets) {
    try {
      await post(message, url);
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
      title: message.title.slice(0, 300),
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
    const env = getEnv();
    const message = {
      kind: "test",
      title: "SecAnalyst test message",
      text: "If you can read this, Teams notifications are working.",
    };
    await post(message, env.TEAMS_WEBHOOK_URL as string);
    if (!env.TEAMS_COVER_WEBHOOK_URL) return "Test message posted to the channel.";
    await post({ ...message, text: "If you can read this, cover-mode notifications will reach you." }, env.TEAMS_COVER_WEBHOOK_URL);
    return "Test message posted to the channel and to the cover webhook.";
  },
};
