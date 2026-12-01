import { open } from "node:fs/promises";
import { createSecureContext } from "node:tls";
import { createIdentityVerifier } from "./auth/index.ts";
import type { GrantResolver, IdentityConfig } from "./auth/index.ts";
import { configurationLimit, configuredPath, exact, readBounded, record, string } from "./config/protected-file.ts";
import { createStatusConnector } from "./connector/status.ts";
import { createKeyVaultCustody } from "./custody/key-vault.ts";
import type { KeyVaultConfig } from "./custody/key-vault.ts";
import type { OpenPassOptions } from "./server.ts";

type VaultClients = Parameters<typeof createKeyVaultCustody>[1];

const grantSnapshotMaxAgeMs = 30_000;

// The protected grant snapshot is replaced atomically by its issuer adapter.
// Re-read it on every resolution and verify its signed record before admission.
async function readGrantFile(path: string, signal: AbortSignal): Promise<string> {
  signal.throwIfAborted();
  const file = await open(path, "r");
  try {
    const bytes = Buffer.alloc(configurationLimit + 1);
    let used = 0;
    while (used < bytes.length) {
      signal.throwIfAborted();
      const { bytesRead } = await file.read(bytes, used, bytes.length - used, null);
      if (bytesRead === 0) break;
      used += bytesRead;
    }
    signal.throwIfAborted();
    if (used > configurationLimit) throw new Error("Grant source exceeds limit");
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, used));
  } finally {
    await file.close();
  }
}

function grantResolver(path: string, clock: () => number): GrantResolver {
  return async (reference, signal) => {
    const snapshot = record(JSON.parse(await readGrantFile(path, signal)));
    exact(snapshot, ["publishedAt", "grants"]);
    const publishedAt = snapshot.publishedAt;
    const now = clock();
    if (typeof publishedAt !== "number" || !Number.isSafeInteger(publishedAt) || publishedAt < 0
      || publishedAt > now || now - publishedAt >= grantSnapshotMaxAgeMs) {
      throw new Error("Grant source is outside its freshness window");
    }
    const grants = record(snapshot.grants);
    if (!Object.hasOwn(grants, reference)) return null;
    const value = grants[reference];
    if (typeof value !== "string" || !value || value.length > 16384) throw new Error("Invalid grant source record");
    return { assertion: value, eligibilityExpiresAt: publishedAt + grantSnapshotMaxAgeMs };
  };
}

interface RuntimeOverrides {
  vaultClients?: VaultClients;
  oidcFetch?: typeof fetch;
  clock?: () => number;
}

export function loadRuntimeOptions(configPath: string, dbPath: string, overrides?: RuntimeOverrides): OpenPassOptions {
  try {
    const config = record(JSON.parse(readBounded(configuredPath(configPath)).toString("utf8")));
    const { upstreamCaFile, enrollmentSecretName, ...required } = config;
    exact(required, ["operatorOrigin", "tlsCertFile", "tlsKeyFile", "identity", "oidc", "keyVault", "upstreamOrigin", "grantsFile"]);
    const identityConfig = record(config.identity);
    exact(identityConfig, ["tenantId", "environment", "operatorIssuer", "operatorSubject", "operatorAudience", "operatorRole",
      "workloadIssuer", "workloadSubject", "brokerAudience", "grantIssuer", "holderRef", "walletRef", "compositionId",
      "operatorJwks", "workloadJwks", "grantJwks", "walletJwks"]);
    const oidc = record(config.oidc);
    exact(oidc, ["issuer", "clientId", "authorizationEndpoint", "tokenEndpoint"]);
    if (oidc.issuer !== identityConfig.operatorIssuer || oidc.clientId !== identityConfig.operatorAudience) {
      throw new TypeError("OIDC and operator enrollment differ");
    }
    const tls = { cert: readBounded(configuredPath(config.tlsCertFile)), key: readBounded(configuredPath(config.tlsKeyFile)) };
    createSecureContext(tls);
    if (enrollmentSecretName !== undefined
      && (typeof enrollmentSecretName !== "string" || !/^[a-z0-9][a-z0-9-]{0,126}$/.test(enrollmentSecretName))) {
      throw new TypeError("Expected a canonical Key Vault secret name");
    }
    const clock = overrides?.clock ?? Date.now;
    const ids = identityConfig as unknown as IdentityConfig;
    const upstream = string(config.upstreamOrigin);
    return {
      enrollmentSecretName,
      dbPath, operatorOrigin: string(config.operatorOrigin), tls, clock,
      identity: createIdentityVerifier(ids, grantResolver(configuredPath(config.grantsFile), clock), clock),
      connector: createStatusConnector(upstream, upstreamCaFile === undefined ? undefined
        : { ca: readBounded(configuredPath(upstreamCaFile)) }),
      custody: createKeyVaultCustody(record(config.keyVault) as unknown as KeyVaultConfig, overrides?.vaultClients),
      oidc: { issuer: string(oidc.issuer), clientId: string(oidc.clientId),
        authorizationEndpoint: string(oidc.authorizationEndpoint), tokenEndpoint: string(oidc.tokenEndpoint) },
      oidcFetch: overrides?.oidcFetch,
    };
  } catch {
    throw new TypeError("Invalid openPass runtime configuration");
  }
}
