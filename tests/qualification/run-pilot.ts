import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { loadRuntimeOptions } from "../../src/runtime.ts";
import { createOpenPass } from "../../src/server.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort, sessionCookieName, transactionCookieName } from "../fixtures/oidc.ts";
import { createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";
import { pilotVaultClients } from "../fixtures/pilot.ts";
import { startStatusUpstream } from "../fixtures/status-upstream.ts";

const host = "127.0.0.1";
const preflightTimeout = 8000;

function cookie(response: Response, name: string) {
  const value = response.headers.getSetCookie().find(entry => entry.startsWith(name + "="));
  assert.ok(value, "Expected browser transaction or session cookie");
  return value.split(";", 1)[0]!;
}

function redirectTo(response: Response, origin: string, code: number) {
  assert(response.status === code, "Unexpected sign-in redirect status");
  const location = response.headers.get("Location");
  assert.ok(location, "Missing sign-in redirect");
  const target = new URL(location, origin);
  assert(target.origin === origin, "Sign-in must stay on the fixture origin");
  return target;
}

function object(value: unknown): Record<string, unknown> {
  assert(value !== null && typeof value === "object" && !Array.isArray(value), "Expected a JSON object");
  return value as Record<string, unknown>;
}

async function signIn(https: typeof fetch, origin: string, issuer: string) {
  const get = (url: URL | string, state?: string) => https(url, {
    redirect: "manual",
    signal: AbortSignal.timeout(preflightTimeout),
    headers: state ? { Cookie: state } : undefined,
  });
  const login = await get(origin + "/auth/login");
  const state = cookie(login, transactionCookieName);
  const provider = await get(redirectTo(login, issuer, 303));
  const callback = redirectTo(provider, origin, 302);
  assert(callback.pathname === "/auth/callback", "Expected the exact callback path");
  const signedIn = await get(callback, state);
  const complete = redirectTo(signedIn, origin, 303);
  assert(complete.pathname === "/auth/complete", "Expected the same-origin completion page");
  const session = cookie(signedIn, sessionCookieName);
  const page = await get(complete, session);
  assert(page.status === 200, "Expected the completion document");
  const vault = await get(origin + "/", session);
  assert(vault.status === 200, "The signed-in vault did not load");
  const csrf = (await vault.text()).match(/<meta name="csrf-token" content="([A-Za-z0-9_-]{43})">/)?.[1];
  assert.ok(csrf, "The vault did not publish a CSRF token");
  return { session, csrf };
}

async function runPilot(serve: boolean) {
  const directory = await mkdtemp(join(tmpdir(), "openpass-configured-pilot-"));
  const close: (() => Promise<void>)[] = [];
  const grants: Record<string, string> = {};
  const stop = new AbortController();
  const stopServing = () => stop.abort();
  process.once("SIGINT", stopServing);
  process.once("SIGTERM", stopServing);
  try {
    const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
    const origin = "https://" + host + ":" + port;
    const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
    close.push(issuer.close);
    const canary = "synthetic-" + randomUUID();
    const upstream = await startStatusUpstream({ tokens: [canary] });
    close.push(upstream.close);
    const vaultUrl = "https://openpass-local-fixture.vault.azure.net";
    const enrollmentSecretName = "openpass-local-fixture-" + randomUUID();
    const { ids, operatorJwks, workloadJwks, grantJwks, walletJwks } = identities;
    const { operation, ...enrollment } = ids;
    const configFile = join(directory, "runtime.json");
    const grantsFile = join(directory, "grants.json");
    const tlsCertFile = join(directory, "operator-cert.pem");
    const tlsKeyFile = join(directory, "operator-key.pem");
    const upstreamCaFile = join(directory, "upstream-cert.pem");
    async function publishGrants() {
      const staged = grantsFile + ".new";
      await writeFile(staged, JSON.stringify({ publishedAt: Date.now(), grants }), { mode: 0o600 });
      await rename(staged, grantsFile);
    }
    await Promise.all([
      writeFile(tlsCertFile, tls.cert, { mode: 0o600 }),
      writeFile(tlsKeyFile, tls.key, { mode: 0o600 }),
      writeFile(upstreamCaFile, upstream.ca, { mode: 0o600 }),
      publishGrants(),
      writeFile(configFile, JSON.stringify({
        operatorOrigin: origin, tlsCertFile, tlsKeyFile, upstreamCaFile, grantsFile,
        upstreamOrigin: upstream.origin, enrollmentSecretName,
        identity: { ...enrollment, operatorIssuer: issuer.issuer, operatorJwks, workloadJwks, grantJwks, walletJwks },
        oidc: { issuer: issuer.issuer, clientId: issuer.clientId, authorizationEndpoint: issuer.authorizationEndpoint,
          tokenEndpoint: issuer.tokenEndpoint },
        keyVault: { vaultUrl, readerClientId: randomUUID(), writerClientId: randomUUID() },
      }), { mode: 0o600 }),
    ]);
    const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
    const fixture = pilotVaultClients(vaultUrl);
    let vaultWrites = 0;
    const app = createOpenPass(loadRuntimeOptions(configFile, join(directory, "pilot.sqlite"), {
      vaultClients: {
        reader: {
          getSecret(name, options) {
            assert.equal(name, enrollmentSecretName, "Read must use the preallocated fixture object");
            return fixture.reader.getSecret(name, options);
          },
        },
        writer: {
          setSecret(name, value) {
            assert.equal(name, enrollmentSecretName, "Write must use the preallocated fixture object");
            vaultWrites++;
            return fixture.writer.setSecret(name, value);
          },
        },
      },
      oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    }));
    close.push(() => new Promise<void>(resolve => {
      app.server.close(() => resolve());
      app.server.closeAllConnections();
    }));
    app.server.listen(port, host);
    await once(app.server, "listening");

    const { session, csrf } = await signIn(https, origin, issuer.issuer);
    assert(issuer.tokenAttempts.length === 1 && issuer.tokenAttempts[0]?.validPkce, "The issuer did not verify S256 PKCE");
    const operator = (path: string, method = "GET", data?: object) => https(origin + path, {
      method,
      signal: AbortSignal.timeout(preflightTimeout),
      headers: { Cookie: session, Origin: origin, "X-CSRF-Token": csrf, "Content-Type": "application/json" },
      ...(data !== undefined && { body: JSON.stringify(data) }),
    });
    const item = { label: "Synthetic status API", secret: canary };
    const [enrolled, duplicate] = (await Promise.all([
      operator("/v1/operator/items", "POST", item),
      operator("/v1/operator/items", "POST", item),
    ])).sort((left, right) => left.status - right.status);
    assert(enrolled?.status === 201, "Synthetic vault enrollment failed");
    assert(duplicate?.status === 409 && object(await duplicate.json()).code === "conflict",
      "Concurrent enrollment must refuse reuse of the fixture");
    assert.equal(vaultWrites, 1, "Duplicate enrollment must not write a second version");
    const itemId = object(await enrolled.json()).item_id;
    assert(typeof itemId === "string", "Enrollment did not return an item ID");
    const issuerGrantId = "local-" + randomUUID();
    grants[issuerGrantId] = await identities.signGrant({ itemId, issuerGrantId, destination: upstream.destination });
    await publishGrants();
    const assigned = await operator("/v1/operator/items/" + itemId + "/grants", "POST", {
      issuer_grant_reference: issuerGrantId,
    });
    assert(assigned.status === 201, "Synthetic openWallet grant assignment failed");
    const grantId = object(await assigned.json()).grant_id;
    assert(typeof grantId === "string", "Assignment did not return a grant ID");
    const requestId = randomUUID();
    const [workload, proof] = await Promise.all([
      identities.signWorkload(),
      identities.signExercise({ requestId, itemId, grantId, destination: upstream.destination }),
    ]);
    const use = await https(origin + "/v1/agent/uses", {
      method: "POST",
      signal: AbortSignal.timeout(preflightTimeout),
      headers: { Authorization: "Bearer " + workload, "X-OpenPass-Wallet-Proof": proof, "Content-Type": "application/json" },
      body: JSON.stringify({ request_id: requestId, item_id: itemId, grant_id: grantId, operation }),
    });
    assert(use.status === 200, "The configured broker refused the synthetic agent read");
    const result = object(await use.json());
    assert(result.request_id === requestId && result.status === "ready", "Incorrect synthetic upstream response");
    const audit = await operator("/v1/operator/audit?item_id=" + itemId);
    assert(audit.status === 200, "The operator could not read the audit");
    const evidence = await audit.text();
    const rows = object(JSON.parse(evidence)).items as unknown;
    assert(Array.isArray(rows), "Expected an audit page");
    assert(rows.some(value => {
      const row = object(value);
      return row.request_id === requestId && row.item_id === itemId && row.grant_id === grantId
        && row.actor_id === ids.holderRef && row.action === "use" && row.outcome === "succeeded";
    }), "The audit did not confirm the authorized use");
    assert(!evidence.includes(canary), "The audit exposed the synthetic canary");
    console.log("Synthetic workflow passed: OIDC sign-in, single fixture enrollment, openWallet grant, agent read and audit.");

    if (serve && !stop.signal.aborted) {
      issuer.setInteractiveAuthorization(true);
      console.log("Operator vault: " + origin);
      console.log("Disposable issuer: " + issuer.issuer);
      console.log("Temporary certificate: " + tlsCertFile);
      console.log("Select Sign in to the vault, then Continue as disposable operator. Stop with Ctrl+C.");
      const deadline = Date.now() + 240_000;
      while (!stop.signal.aborted && Date.now() < deadline) {
        await delay(Math.max(0, Math.min(10_000, deadline - Date.now())), undefined, { signal: stop.signal }).catch((error: unknown) => {
          if (!stop.signal.aborted) throw error;
        });
        if (!stop.signal.aborted) await publishGrants();
      }
    }
  } finally {
    process.off("SIGINT", stopServing);
    process.off("SIGTERM", stopServing);
    await Promise.allSettled(close.reverse().map(shutdown => shutdown()));
    await rm(directory, { recursive: true, force: true });
  }
}

const args = process.argv.slice(2);
if (args.length > 1 || (args.length === 1 && args[0] !== "--serve")) {
  console.error("Usage: node tests/qualification/run-pilot.ts [--serve]");
  process.exitCode = 2;
} else {
  try {
    await runPilot(args[0] === "--serve");
  } catch (error) {
    const assertion = error instanceof assert.AssertionError ? error.message : "";
    console.error("The synthetic openPass pilot failed." + (assertion ? " " + assertion : ""));
    process.exitCode = 1;
  }
}
