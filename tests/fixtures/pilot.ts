import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createIdentityVerifier } from "../../src/auth/index.ts";
import { createStatusConnector } from "../../src/connector/status.ts";
import { createKeyVaultCustody } from "../../src/custody/key-vault.ts";
import { createOpenPass } from "../../src/server.ts";
import { createCustodyFixture } from "./custody.ts";
import { createIdentityFixture } from "./identity.ts";
import { startStatusUpstream } from "./status-upstream.ts";

export const asJson = (body: unknown) => ({ body: JSON.stringify(body), headers: { "Content-Type": "application/json" } });

export function pilotVaultClients(vaultUrl: string, custody = createCustodyFixture()): NonNullable<Parameters<typeof createKeyVaultCustody>[1]> {
  const versions = new Map<string, string>();
  return {
    reader: {
      async getSecret(name, options) {
        const version = options?.version ?? "";
        const stored = versions.get(version);
        if (!stored) throw Object.assign(new Error("missing fixture version"), { statusCode: 404 });
        const value = await custody.reader.read(name, stored);
        return { name, value, properties: { name, vaultUrl, version, enabled: true } };
      },
    },
    writer: {
      async setSecret(name, value) {
        const version = randomUUID().replaceAll("-", "");
        versions.set(version, await custody.writer.write(name, value));
        return { name, properties: { name, vaultUrl, version, enabled: true } };
      },
    },
  };
}

export async function pilot({ useKeyVaultAdapter = false, keyVaultClients, enrollmentSecretName }: {
  enrollmentSecretName?: string;
  useKeyVaultAdapter?: boolean;
  keyVaultClients?: Parameters<typeof createKeyVaultCustody>[1];
} = {}) {
  const directory = await mkdtemp(join(tmpdir(), "openpass-pilot-"));
  const dbPath = join(directory, "pilot.db");
  const identities = await createIdentityFixture();
  const grants = new Map<string, string>();
  const grantResolution = { available: true };
  const identity = createIdentityVerifier(identitiesConfig(), async ref => {
    if (!grantResolution.available) throw new Error("synthetic resolver unavailable");
    return grants.get(ref) ?? null;
  });
  function identitiesConfig() {
    const { ids, operatorJwks, workloadJwks, grantJwks, walletJwks } = identities;
    return { ...ids, operatorJwks, workloadJwks, grantJwks, walletJwks };
  }

  const secret = "synthetic-" + randomUUID();
  const replacement = "synthetic-" + randomUUID();
  const upstream = await startStatusUpstream({ tokens: [secret, replacement] });
  const connector = createStatusConnector(upstream.origin, { ca: upstream.ca, timeoutMs: 500 });
  const custody = createCustodyFixture();
  const vaultUrl = "https://openpass-test.vault.azure.net";
  const keyVault = createKeyVaultCustody({ vaultUrl, readerClientId: randomUUID(), writerClientId: randomUUID() },
    keyVaultClients ?? pilotVaultClients(vaultUrl, custody));

  const reservation = createServer().listen(0, "127.0.0.1");
  await once(reservation, "listening");
  const address = reservation.address();
  assert.ok(address && typeof address !== "string");
  const { port } = address;
  await new Promise<void>((resolve, reject) => reservation.close(err => err ? reject(err) : resolve()));
  const origin = `http://127.0.0.1:${port}`;
  const app = createOpenPass({ dbPath, operatorOrigin: origin, identity, enrollmentSecretName,
    custody: useKeyVaultAdapter || keyVaultClients ? keyVault : custody, connector });
  app.server.listen(port, "127.0.0.1");
  await once(app.server, "listening");
  const nonce = randomUUID();
  const session = await app.openOperatorSession(await identities.signOperator({ nonce }), nonce);
  const results: string[] = [];

  async function send(path: string, init: RequestInit = {}) {
    const response = await fetch(origin + path, { ...init, signal: AbortSignal.timeout(3000) });
    const text = await response.text();
    results.push(text);
    return { status: response.status, headers: response.headers, text,
      json: () => JSON.parse(text) as Record<string, unknown> };
  }

  function operator(path: string, method = "GET", body?: unknown, overrides: Record<string, string> = {}) {
    const headers: Record<string, string> = { Cookie: session.cookie, Origin: origin, "X-CSRF-Token": session.csrfToken };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    return send(path, { method, headers: { ...headers, ...overrides },
      ...(body !== undefined && { body: JSON.stringify(body) }) });
  }

  async function enrollAndGrant() {
    const enrolled = await operator("/v1/operator/items", "POST", { label: "Synthetic API", secret });
    assert.equal(enrolled.status, 201);
    const itemId = String(enrolled.json().item_id);
    const versionId = String(enrolled.json().active_version_id);
    const issuerGrantId = "test-grant-" + randomUUID();
    grants.set(issuerGrantId, await identities.signGrant({ itemId, issuerGrantId, destination: upstream.destination }));
    const assigned = await operator(`/v1/operator/items/${itemId}/grants`, "POST", { issuer_grant_reference: issuerGrantId });
    assert.equal(assigned.status, 201);
    return { itemId, versionId, grantId: String(assigned.json().grant_id), issuerGrantId };
  }

  async function use(itemId: string, grantId: string, options: {
    requestId?: string; omitProof?: boolean; workload?: string; proof?: string;
  } = {}) {
    const requestId = options.requestId ?? randomUUID();
    const auth = await (options.workload ?? identities.signWorkload());
    const headers: Record<string, string> = { "Content-Type": "application/json", Authorization: `Bearer ${auth}` };
    if (!options.omitProof) headers["X-OpenPass-Wallet-Proof"] = await (options.proof
      ?? identities.signExercise({ itemId, grantId, requestId, destination: upstream.destination }));
    return send("/v1/agent/uses", { method: "POST", headers, body: JSON.stringify({
      request_id: requestId, item_id: itemId, grant_id: grantId, operation: "service-status",
    }) });
  }

  async function close() {
    await new Promise<void>((resolve, reject) => {
      app.server.close(err => err ? reject(err) : resolve());
      app.server.closeAllConnections();
    });
    await upstream.close();
    await rm(directory, { recursive: true, force: true });
  }

  return { app, dbPath, identities, grants, grantResolution, upstream, custody, identity, session,
    secret, replacement, results, send, operator, enrollAndGrant, use, close };
}
