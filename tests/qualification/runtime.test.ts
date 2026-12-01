import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { admitUse } from "../../src/policy/admit-use.ts";
import { openStore } from "../../src/storage/store.ts";
import { failVersion, stageVersion } from "../../src/storage/versions.ts";
import { pilot } from "../fixtures/pilot.ts";
import { loadRuntimeOptions } from "../../src/runtime.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { createOidcTls } from "../fixtures/oidc-issuer.ts";

test("T023 runtime composes exact-version Key Vault, OIDC and the current signed grant file", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-runtime-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const tls = await createOidcTls();
  let now = Date.now();
  const clock = () => now;
  const identities = await createIdentityFixture(clock);
  const configPath = join(directory, "configuration.json");
  const grantsFile = join(directory, "grants.json");
  const tlsCertFile = join(directory, "tls-cert.pem");
  const tlsKeyFile = join(directory, "tls-key.pem");
  const dbPath = join(directory, "data.db");
  const vaultUrl = "https://openpass-runtime-test.vault.azure.net";
  const { ids, operatorJwks, workloadJwks, grantJwks, walletJwks } = identities;
  const config = {
    operatorOrigin: "https://127.0.0.1:8047",
    identity: { ...ids, operatorJwks, workloadJwks, grantJwks, walletJwks },
    oidc: {
      issuer: ids.operatorIssuer, clientId: ids.operatorAudience,
      authorizationEndpoint: ids.operatorIssuer + "/authorize", tokenEndpoint: ids.operatorIssuer + "/token",
    },
    keyVault: { vaultUrl, readerClientId: randomUUID(), writerClientId: randomUUID() },
    upstreamOrigin: "https://fixed-upstream.invalid", grantsFile, tlsCertFile, tlsKeyFile,
  };
  const { operation: _fixtureOperation, ...enrollment } = config.identity;
  const valid = { ...config, identity: enrollment, enrollmentSecretName: "openpass-qualification-fixture" };
  const token = "runtime-synthetic-" + randomUUID();
  const version = randomUUID().replaceAll("-", "");
  const attempts: string[] = [];
  const clients = {
    reader: {
      async getSecret(name: string, options?: { version?: string }) {
        assert.equal(options?.version, version);
        attempts.push("read");
        return { name, value: token, properties: { name, vaultUrl, version, enabled: true } };
      },
    },
    writer: {
      async setSecret(name: string, value: string) {
        assert.equal(value === token, true);
        attempts.push("write");
        return { name, properties: { name, vaultUrl, version, enabled: true } };
      },
    },
  };
  const itemId = randomUUID();
  const issuerGrantId = "grant-" + randomUUID();
  const destination = config.upstreamOrigin + "/v1/status";
  const grant = await identities.signGrant({ itemId, issuerGrantId, destination });
  await Promise.all([
    writeFile(tlsCertFile, tls.cert, { mode: 0o600 }),
    writeFile(tlsKeyFile, tls.key, { mode: 0o600 }),
    writeFile(grantsFile, JSON.stringify({ publishedAt: now, grants: { [issuerGrantId]: grant } }), { mode: 0o600 }),
    writeFile(configPath, JSON.stringify(valid), { mode: 0o600 }),
  ]);
  const runtime = loadRuntimeOptions(configPath, dbPath, { vaultClients: clients, clock });
  assert.equal(runtime.dbPath, dbPath);
  assert.equal(runtime.enrollmentSecretName, valid.enrollmentSecretName);
  assert.ok(runtime.tls);
  assert.equal(runtime.oidc?.clientId, ids.operatorAudience);
  assert.equal(runtime.connector?.destination, destination);
  assert.ok(runtime.custody && runtime.identity);
  const name = "fixture-" + randomUUID();
  assert.equal(await runtime.custody.writer.write(name, token), version);
  assert.equal(await runtime.custody.reader.read(name, version) === token, true);
  assert.deepEqual(attempts, ["write", "read"]);
  const resolved = await runtime.identity.verifyGrant(issuerGrantId, itemId, destination);
  assert.equal(resolved.issuerGrantId, issuerGrantId);
  assert.equal(resolved.eligibilityExpiresAt, now + 30000);
  assert.ok(resolved.expiresAt > resolved.eligibilityExpiresAt);
  now += 30000;
  await assert.rejects(runtime.identity.verifyGrant(issuerGrantId, itemId, destination), { message: "grant_source_unavailable" });
  await writeFile(grantsFile, JSON.stringify({ publishedAt: now + 1, grants: { [issuerGrantId]: grant } }));
  await assert.rejects(runtime.identity.verifyGrant(issuerGrantId, itemId, destination), { message: "grant_source_unavailable" });
  await writeFile(grantsFile, JSON.stringify({ publishedAt: now, grants: {} }));
  await assert.rejects(runtime.identity.verifyGrant(issuerGrantId, itemId, destination), { message: "grant_invalid" });
  await rm(grantsFile);
  await assert.rejects(runtime.identity.verifyGrant(issuerGrantId, itemId, destination), { message: "grant_source_unavailable" });

  for (const config of [
    { ...valid, oidc: { ...valid.oidc, clientId: "unrelated" } },
    { ...valid, keyVault: { ...valid.keyVault, writerClientId: valid.keyVault.readerClientId } },
    { ...valid, grantsFile: "untrusted-relative-path" },
    { ...valid, upstreamCaFile: "untrusted-relative-path" },
    { ...valid, enrollmentSecretName: "CaseSensitiveAlias" },
    { ...valid, enrollmentSecretName: "secrets/another-name" },
    { ...valid, enrollmentSecretName: null },
    { ...valid, staging: {} },
    { ...valid, pilot: {} },
  ]) {
    await writeFile(configPath, JSON.stringify(config));
    assert.throws(() => loadRuntimeOptions(configPath, dbPath, { vaultClients: clients }), {
      message: "Invalid openPass runtime configuration",
    });
  }
});

test("The broker refuses expired leases and unsupported source revisions", async t => {
  const h = await pilot();
  t.after(h.close);
  const { itemId, grantId, issuerGrantId } = await h.enrollAndGrant();
  const { holderRef, tenantId, compositionId } = h.identities.ids;
  const now = Date.now();
  const context = { tenant: tenantId, actor: holderRef, itemId, grantId, requestId: randomUUID(), clock: () => now };
  const db = openStore(h.dbPath, context.clock, h.upstream.destination);
  try {
    assert.throws(() => admitUse(db, context, { issuerGrantId, holderRef, compositionId, eligibilityExpiresAt: now }, [now + 60000]), {
      message: "dependency_unavailable",
    });
    assert.equal(db.prepare("SELECT state FROM uses WHERE request_id=?").get(context.requestId), undefined);
    const revised = { ...context, requestId: randomUUID() };
    const foreign = { issuerGrantId, holderRef, compositionId, eligibilityExpiresAt: now + 60000, sourceRevision: 1 };
    assert.throws(() => admitUse(db, revised, foreign, [now + 60000]), { message: "dependency_unavailable" });
    assert.equal(db.prepare("SELECT state FROM uses WHERE request_id=?").get(revised.requestId), undefined);
    assert.equal(db.prepare("SELECT detail FROM audit WHERE request_id=?").get(context.requestId)?.detail, "grant_source_unavailable");
  } finally {
    db.close();
  }
});

test("T023 retains the fixture reservation after an unconfirmed write and restart", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-fixture-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const dbPath = join(directory, "pilot.sqlite");
  const actor = { tenant: "fixture-tenant", actor: "fixture-operator", itemId: randomUUID(), clock: Date.now };
  const item = { label: "Disposable status credential", name: "openpass-qualification-fixture" };
  const db = openStore(dbPath);
  try {
    const staged = stageVersion(db, actor, item);
    failVersion(db, actor, staged, "write_unconfirmed");
  } finally {
    db.close();
  }

  const reopened = openStore(dbPath);
  try {
    assert.throws(() => stageVersion(reopened, { ...actor, itemId: randomUUID() }, item), { message: "conflict" });
    assert.throws(() => stageVersion(reopened, {
      ...actor, tenant: "other-fixture-tenant", itemId: randomUUID(),
    }, item), { message: "conflict" });
    assert.deepEqual(reopened.prepare("SELECT id FROM items").all().map(row => row.id), [actor.itemId]);
  } finally {
    reopened.close();
  }
});
