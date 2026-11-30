import type { ConnectorId } from "@/lib/connectors-meta";

export type SyncMode = "live" | "demo";

/** Counts shown in the sync history, e.g. { assets: 132, findings: 911 }. */
export type SyncSummary = Record<string, number | string>;

export type SyncContext = {
  now: Date;
  /** Connector-owned state persisted between runs. */
  cursor: Record<string, unknown>;
};

export interface Connector {
  id: ConnectorId;
  /** Minutes between scheduled syncs. 0 means the connector is never scheduled. */
  intervalMinutes: number;
  /** Whether it can run on built-in sample data while unconfigured. */
  hasDemo: boolean;
  /**
   * False when the connector is deliberately not in use (for example the
   * vulnerability scanner that was not chosen). It then neither syncs nor
   * shows demo data. Omitted means always enabled.
   */
  isEnabled?(): boolean;
  /** True when the credentials it needs are present in the environment. */
  isConfigured(): boolean;
  /** Make one cheap live call. Resolves to a short message, rejects on failure. */
  test(): Promise<string>;
  sync?(mode: SyncMode, ctx: SyncContext): Promise<SyncSummary>;
  /** Remove everything this connector wrote. Runs when it switches demo ↔ live. */
  purge?(): void;
}

export class ConnectorError extends Error {
  constructor(
    message: string,
    public readonly status?: number,
  ) {
    super(message);
    this.name = "ConnectorError";
  }
}
