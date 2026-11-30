import "server-only";
import { z } from "zod";

const optional = z
  .string()
  .optional()
  .transform((v) => (v && v.trim() !== "" ? v.trim() : undefined));

const schema = z.object({
  NODE_ENV: z.enum(["development", "production", "test"]).default("development"),
  APP_BASE_URL: z.string().url().default("http://localhost:3000"),
  DATABASE_PATH: z.string().default("./data/secanalyst.db"),

  AUTH_MODE: z.enum(["dev", "entra"]).optional(),
  DEV_ROLE: z.enum(["Admin", "Viewer"]).default("Admin"),

  ENTRA_TENANT_ID: optional,
  ENTRA_SIGNIN_CLIENT_ID: optional,
  ENTRA_SIGNIN_CERT_THUMBPRINT_SHA256: optional,
  ENTRA_SIGNIN_CERT_KEY_PATH: optional,
  ENTRA_SIGNIN_CLIENT_SECRET: optional,

  ENTRA_CONNECTOR_CLIENT_ID: optional,
  ENTRA_CONNECTOR_CERT_THUMBPRINT_SHA256: optional,
  ENTRA_CONNECTOR_CERT_KEY_PATH: optional,
  ENTRA_CONNECTOR_CLIENT_SECRET: optional,
  AZURE_SUBSCRIPTION_IDS: optional,

  TENABLE_BASE_URL: z.string().url().default("https://cloud.tenable.com"),
  TENABLE_ACCESS_KEY: optional,
  TENABLE_SECRET_KEY: optional,

  /** Which vulnerability scanner is in use. Defaults to whichever has credentials, else Tenable. */
  VULN_SCANNER: z.enum(["tenable", "qualys"]).optional(),
  /** Your platform's API server, e.g. https://qualysapi.qg1.apps.qualys.co.uk */
  QUALYS_API_URL: optional,
  QUALYS_USERNAME: optional,
  QUALYS_PASSWORD: optional,

  JIRA_BASE_URL: optional,
  JIRA_EMAIL: optional,
  JIRA_API_TOKEN: optional,
  JIRA_CLOUD_ID: optional,
  JIRA_PROJECT_KEY: optional,
  JIRA_ISSUE_TYPE: z.string().default("Task"),

  TEAMS_WEBHOOK_URL: optional,
  TEAMS_WEBHOOK_HOST_ALLOW: optional,
  /** Optional second webhook used while cover mode is on (a deputy's chat or channel). */
  TEAMS_COVER_WEBHOOK_URL: optional,

  AUVIK_REGION: optional,
  AUVIK_USERNAME: optional,
  AUVIK_API_KEY: optional,

  KEV_FEED: z.enum(["on", "off"]).default("on"),
});

export type Env = z.infer<typeof schema> & {
  authMode: "dev" | "entra";
  isProduction: boolean;
  vulnScanner: "tenable" | "qualys";
};

let cached: Env | undefined;

/**
 * Validated environment. Parsed lazily so `next build` does not need runtime
 * configuration, and cached for the life of the process.
 */
export function getEnv(): Env {
  if (cached) return cached;
  const parsed = schema.safeParse(process.env);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .map((i) => `${i.path.join(".")}: ${i.message}`)
      .join("; ");
    throw new Error(`Invalid configuration: ${issues}`);
  }
  const env = parsed.data;
  const isProduction = env.NODE_ENV === "production";
  const authMode = env.AUTH_MODE ?? (isProduction ? "entra" : "dev");

  if (isProduction && authMode === "dev") {
    throw new Error(
      "AUTH_MODE=dev is refused in production. Set AUTH_MODE=entra and configure the ENTRA_SIGNIN_* variables.",
    );
  }
  if (authMode === "entra") {
    const missing = [
      !env.ENTRA_TENANT_ID && "ENTRA_TENANT_ID",
      !env.ENTRA_SIGNIN_CLIENT_ID && "ENTRA_SIGNIN_CLIENT_ID",
      !(
        (env.ENTRA_SIGNIN_CERT_THUMBPRINT_SHA256 && env.ENTRA_SIGNIN_CERT_KEY_PATH) ||
        env.ENTRA_SIGNIN_CLIENT_SECRET
      ) && "ENTRA_SIGNIN_CERT_* (or ENTRA_SIGNIN_CLIENT_SECRET)",
    ].filter(Boolean);
    if (missing.length > 0) {
      throw new Error(`AUTH_MODE=entra requires: ${missing.join(", ")}`);
    }
    if (isProduction && !env.APP_BASE_URL.startsWith("https://")) {
      throw new Error("APP_BASE_URL must be https in production.");
    }
  }

  const hasTenable = Boolean(env.TENABLE_ACCESS_KEY && env.TENABLE_SECRET_KEY);
  const hasQualys = Boolean(env.QUALYS_API_URL && env.QUALYS_USERNAME && env.QUALYS_PASSWORD);
  if (hasTenable && hasQualys && !env.VULN_SCANNER) {
    throw new Error(
      "Both Tenable and Qualys credentials are set. Set VULN_SCANNER=tenable or VULN_SCANNER=qualys to say which one is in use.",
    );
  }
  const vulnScanner = env.VULN_SCANNER ?? (hasQualys ? "qualys" : "tenable");

  cached = { ...env, authMode, isProduction, vulnScanner };
  return cached;
}

/** For tests only. */
export function resetEnvCache() {
  cached = undefined;
}
