import "server-only";
import { getAppToken } from "@/server/auth/msal";
import { httpJson } from "../http";

const GRAPH = "https://graph.microsoft.com/v1.0";
const ALLOW = ["graph.microsoft.com"];

type Page<T> = { value?: T[]; "@odata.nextLink"?: string };

async function headers() {
  return { Authorization: `Bearer ${await getAppToken("https://graph.microsoft.com")}` };
}

export async function graphGet<T>(label: string, path: string): Promise<T> {
  return httpJson<T>(`${GRAPH}${path}`, { label, allowHosts: ALLOW, headers: await headers() });
}

/** Follow @odata.nextLink until exhausted or `maxItems` is reached. */
export async function graphGetAll<T>(label: string, path: string, maxItems = 5000): Promise<T[]> {
  const items: T[] = [];
  let url: string | undefined = `${GRAPH}${path}`;
  while (url && items.length < maxItems) {
    // nextLink is checked against the same host allow-list as every other call.
    const page: Page<T> = await httpJson<Page<T>>(url, {
      label,
      allowHosts: ALLOW,
      headers: await headers(),
    });
    items.push(...(page.value ?? []));
    url = page["@odata.nextLink"];
  }
  return items;
}

export async function graphPost<T>(label: string, path: string, body: unknown): Promise<T> {
  return httpJson<T>(`${GRAPH}${path}`, {
    label,
    allowHosts: ALLOW,
    method: "POST",
    headers: await headers(),
    body,
  });
}
