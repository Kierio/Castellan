import "server-only";
import fs from "node:fs";
import {
  ConfidentialClientApplication,
  CryptoProvider,
  type Configuration,
} from "@azure/msal-node";
import { getEnv } from "@/server/env";

type Credential =
  | { clientCertificate: { thumbprintSha256: string; privateKey: string } }
  | { clientSecret: string };

function credential(
  thumbprint: string | undefined,
  keyPath: string | undefined,
  secret: string | undefined,
): Credential | null {
  if (thumbprint && keyPath) {
    return {
      clientCertificate: {
        thumbprintSha256: thumbprint.replace(/[:\s]/g, ""),
        privateKey: fs.readFileSync(keyPath, "utf8"),
      },
    };
  }
  if (secret) return { clientSecret: secret };
  return null;
}

function build(clientId: string, cred: Credential): ConfidentialClientApplication {
  const env = getEnv();
  const config: Configuration = {
    auth: {
      clientId,
      authority: `https://login.microsoftonline.com/${env.ENTRA_TENANT_ID}`,
      ...cred,
    },
    system: { loggerOptions: { piiLoggingEnabled: false } },
  };
  return new ConfidentialClientApplication(config);
}

const globalForMsal = globalThis as unknown as {
  __msalSignIn?: ConfidentialClientApplication;
  __msalConnector?: ConfidentialClientApplication;
};

/** App registration used only for user sign-in. */
export function getSignInClient(): ConfidentialClientApplication {
  if (!globalForMsal.__msalSignIn) {
    const env = getEnv();
    const cred = credential(
      env.ENTRA_SIGNIN_CERT_THUMBPRINT_SHA256,
      env.ENTRA_SIGNIN_CERT_KEY_PATH,
      env.ENTRA_SIGNIN_CLIENT_SECRET,
    );
    if (!env.ENTRA_TENANT_ID || !env.ENTRA_SIGNIN_CLIENT_ID || !cred) {
      throw new Error("Entra sign-in is not configured.");
    }
    globalForMsal.__msalSignIn = build(env.ENTRA_SIGNIN_CLIENT_ID, cred);
  }
  return globalForMsal.__msalSignIn;
}

/** True when the read-only connector app registration is configured. */
export function isConnectorAppConfigured(): boolean {
  const env = getEnv();
  return Boolean(
    env.ENTRA_TENANT_ID &&
      env.ENTRA_CONNECTOR_CLIENT_ID &&
      ((env.ENTRA_CONNECTOR_CERT_THUMBPRINT_SHA256 && env.ENTRA_CONNECTOR_CERT_KEY_PATH) ||
        env.ENTRA_CONNECTOR_CLIENT_SECRET),
  );
}

/**
 * App-only access token for Microsoft Graph or Azure Resource Manager.
 * MSAL caches the token in memory and refreshes it when it nears expiry.
 */
export async function getAppToken(
  resource: "https://graph.microsoft.com" | "https://management.azure.com",
): Promise<string> {
  if (!globalForMsal.__msalConnector) {
    const env = getEnv();
    const cred = credential(
      env.ENTRA_CONNECTOR_CERT_THUMBPRINT_SHA256,
      env.ENTRA_CONNECTOR_CERT_KEY_PATH,
      env.ENTRA_CONNECTOR_CLIENT_SECRET,
    );
    if (!env.ENTRA_TENANT_ID || !env.ENTRA_CONNECTOR_CLIENT_ID || !cred) {
      throw new Error("The Microsoft connector app registration is not configured.");
    }
    globalForMsal.__msalConnector = build(env.ENTRA_CONNECTOR_CLIENT_ID, cred);
  }
  const result = await globalForMsal.__msalConnector.acquireTokenByClientCredential({
    scopes: [`${resource}/.default`],
  });
  if (!result?.accessToken) throw new Error("Entra did not return an access token.");
  return result.accessToken;
}

export const msalCrypto = new CryptoProvider();
