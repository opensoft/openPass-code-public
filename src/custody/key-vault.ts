import { ManagedIdentityCredential } from "@azure/identity";
import { SecretClient, type KeyVaultSecret } from "@azure/keyvault-secrets";
import { CustodyError, type SecretReader, type SecretWriter } from "./index.ts";

export interface KeyVaultConfig {
  vaultUrl: string;
  readerClientId: string;
  writerClientId: string;
  timeoutMs?: number;
}

interface VaultClients {
  reader: Pick<SecretClient, "getSecret">;
  writer: Pick<SecretClient, "setSecret">;
}

const vaultAddress = /^https:\/\/[a-z](?![a-z\d-]*--)[a-z\d-]{1,22}[a-z\d]\.vault\.azure\.net\/?$/i;
const clientId = /^[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/i;
const secretName = /^[a-z\d-]{1,127}$/i;
const secretVersion = /^[a-f\d]{32}$/i;
const configFields = new Set(["vaultUrl", "readerClientId", "writerClientId", "timeoutMs"]);

function managedClient(vaultUrl: string, id: string): SecretClient {
  return new SecretClient(vaultUrl, new ManagedIdentityCredential({ clientId: id }), {
    retryOptions: { maxRetries: 0 },
    redirectOptions: { maxRetries: 0 },
    disableChallengeResourceVerification: false,
  });
}

async function vaultCall<T>(timeoutMs: number, operation: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new CustodyError("unavailable"));
    }, timeoutMs);
  });
  try {
    return await Promise.race([operation(controller.signal), deadline]);
  } catch (error) {
    // SDK errors may contain request bodies, addresses, or server-supplied text.
    const missing = error !== null && typeof error === "object"
      && "statusCode" in error && error.statusCode === 404;
    throw new CustodyError(missing ? "missing" : "unavailable");
  } finally {
    clearTimeout(timer);
  }
}

function checkedVersion(secret: KeyVaultSecret, vaultUrl: string, name: string): string {
  const properties = secret?.properties;
  if (secret?.name !== name || properties?.name !== name || properties.vaultUrl !== vaultUrl
    || typeof properties.version !== "string" || !secretVersion.test(properties.version)) {
    throw new CustodyError("unavailable");
  }
  if (properties.enabled === false) throw new CustodyError("disabled");
  if (properties.enabled !== true) throw new CustodyError("unavailable");
  return properties.version;
}

export function createKeyVaultCustody(config: KeyVaultConfig, clients?: VaultClients): {
  reader: SecretReader;
  writer: SecretWriter;
} {
  if (!config || Object.keys(config).some((key) => !configFields.has(key))
    || typeof config.vaultUrl !== "string" || !vaultAddress.test(config.vaultUrl)
    || typeof config.readerClientId !== "string" || !clientId.test(config.readerClientId)
    || typeof config.writerClientId !== "string" || !clientId.test(config.writerClientId)
    || config.readerClientId.toLowerCase() === config.writerClientId.toLowerCase()) {
    throw new TypeError("Invalid Key Vault configuration");
  }
  const timeoutMs = config.timeoutMs === undefined ? 5_000 : config.timeoutMs;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 30_000) {
    throw new TypeError("Invalid Key Vault timeout");
  }

  const vaultUrl = new URL(config.vaultUrl).origin;
  const readerClient = clients ? clients.reader : managedClient(vaultUrl, config.readerClientId);
  const writerClient = clients ? clients.writer : managedClient(vaultUrl, config.writerClientId);
  return {
    reader: {
      async read(name, version) {
        if (typeof name !== "string" || !secretName.test(name)
          || typeof version !== "string" || !secretVersion.test(version)) {
          throw new CustodyError("missing");
        }
        const secret = await vaultCall(timeoutMs, (abortSignal) =>
          readerClient.getSecret(name, { version, abortSignal }));
        if (checkedVersion(secret, vaultUrl, name) !== version
          || typeof secret.value !== "string" || secret.value.length === 0) {
          throw new CustodyError("unavailable");
        }
        return secret.value;
      },
    },
    writer: {
      async write(name, value) {
        if (typeof name !== "string" || !secretName.test(name)
          || typeof value !== "string" || value.length === 0) {
          throw new CustodyError("unavailable");
        }
        const created = await vaultCall(timeoutMs, (abortSignal) =>
          writerClient.setSecret(name, value, { enabled: true, abortSignal }));
        return checkedVersion(created, vaultUrl, name);
      },
    },
  };
}
