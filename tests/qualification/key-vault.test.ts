import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { join, dirname } from "node:path";
import { backup, DatabaseSync } from "node:sqlite";
import test, { type TestContext } from "node:test";
import { format } from "node:util";
import type { GetSecretOptions } from "@azure/keyvault-secrets";
import { createStatusConnector } from "../../src/connector/status.ts";
import { createKeyVaultCustody } from "../../src/custody/key-vault.ts";
import { revokeGrant } from "../../src/policy/revoke.ts";
import { createOpenPass } from "../../src/server.ts";
import { openStore } from "../../src/storage/store.ts";
import { pilot } from "../fixtures/pilot.ts";

// The aliases and events model separate SDK clients. Azure assigns the real
// permissions and emits its own diagnostics during the environment qualification.
const vaultUrl = "https://openpass-test.vault.azure.net";
function sdkFixture() {
  const versions = new Map<string, { name: string; value: string; enabled: boolean }>();
  const reads: { name: string; version: string; at: number }[] = [];
  const writes: { name: string; version: string; at: number }[] = [];
  const faults = { readError: "", lostWriteResponse: false };
  let holdWrite: (() => Promise<void>) | undefined;
  const denied = async () => { throw Object.assign(new Error("fixture access refused"), { statusCode: 403 }); };
  const reader = {
    async getSecret(name: string, options?: GetSecretOptions) {
      const version = options?.version ?? "";
      reads.push({ name, version, at: Date.now() });
      if (faults.readError) throw new Error(faults.readError);
      const entry = versions.get(version);
      if (!entry || entry.name !== name) throw Object.assign(new Error("fixture missing"), { statusCode: 404 });
      return { name, value: entry.value, properties: { name, version, vaultUrl, enabled: entry.enabled } };
    },
    setSecret: denied,
  };
  const writer = {
    getSecret: denied,
    async setSecret(name: string, value: string) {
      const version = randomUUID().replaceAll("-", "");
      versions.set(version, { name, value, enabled: true });
      writes.push({ name, version, at: Date.now() });
      const hold = holdWrite;
      holdWrite = undefined;
      await hold?.();
      if (faults.lostWriteResponse) throw new Error("fixture lost set response");
      return { name, properties: { name, version, vaultUrl, enabled: true } };
    },
  };
  function pauseNextSet() {
    const entered = Promise.withResolvers<void>();
    const released = Promise.withResolvers<void>();
    holdWrite = () => { entered.resolve(); return released.promise; };
    return { entered: entered.promise, release: released.resolve };
  }
  return { clients: { reader, writer }, versions, reads, writes, faults, pauseNextSet };
}

async function setup(t: TestContext) {
  const sdk = sdkFixture();
  const h = await pilot({ useKeyVaultAdapter: true, keyVaultClients: sdk.clients });
  t.after(h.close);
  const item = await h.enrollAndGrant();
  const first = sdk.writes[0];
  assert.ok(first);
  const rotate = (secret: string, expectedVersion: string = item.versionId) =>
    h.operator("/v1/operator/items/" + item.itemId + "/rotations", "POST", {
      expected_version_id: expectedVersion, secret,
    });
  const use = () => h.use(item.itemId, item.grantId);
  return { sdk, h, ...item, first, rotate, use };
}

test("KV-01", async t => {
  const { sdk, h, first, use } = await setup(t);
  const readCount = sdk.reads.length;
  const dispatches = h.upstream.attempts.length;
  const response = await use();
  assert.equal(response.status, 200);
  assert.equal(response.json().status, "ready");
  assert.deepEqual(sdk.reads.slice(readCount).map(({ name, version }) => [name, version]),
    [[first.name, first.version]]);
  assert.deepEqual(h.upstream.attempts.slice(dispatches).map(a => [a.method, a.fixedPath, a.authenticated]),
    [["GET", true, true]]);
});

test("KV-02", async t => {
  const { sdk, h, first, itemId, rotate } = await setup(t);
  assert.equal((await rotate(h.replacement)).status, 200);
  assert.equal(sdk.writes.length, 2);
  const staged = sdk.writes[1]!;
  assert.equal(staged.name, first.name);
  assert.notEqual(staged.version, first.version);
  assert.equal(sdk.reads.at(-1)?.version, staged.version);
  await assert.rejects(sdk.clients.reader.setSecret(), { statusCode: 403 });
  await assert.rejects(sdk.clients.writer.getSecret(), { statusCode: 403 });
  const reads = sdk.reads.length;
  const valuePath = "/v1/operator/items/" + itemId + "/secret";
  assert.equal((await h.operator(valuePath)).status, 400);
  const workload = await h.identities.signWorkload();
  assert.equal((await h.send(valuePath, { headers: { Authorization: "Bearer " + workload } })).status, 401);
  assert.equal(sdk.reads.length, reads);
  assert.equal(sdk.writes.length, 2);
});

test("KV-03", { timeout: 10000 }, async t => {
  const { sdk, h, first, rotate, use } = await setup(t);
  const gate = sdk.pauseNextSet();
  const goodRotation = rotate(h.replacement);
  try {
    await gate.entered;
    assert.equal((await use()).status, 200);
    assert.equal(sdk.reads.at(-1)?.version, first.version);
    assert.equal((await rotate("synthetic-invalid-" + randomUUID())).status, 502);
    assert.equal((await use()).status, 200);
    assert.equal(sdk.reads.at(-1)?.version, first.version);
  } finally {
    gate.release();
    await goodRotation;
  }
  assert.equal((await goodRotation).status, 200);
  const active = sdk.writes[1]!;
  assert.equal((await use()).status, 200);
  assert.equal(sdk.reads.at(-1)?.version, active.version);
  assert.equal((await rotate(h.replacement)).status, 409);
  assert.equal(sdk.writes.length, 3);
  const old = await sdk.clients.reader.getSecret(first.name, { version: first.version });
  assert.ok(old.value === h.secret);
  const before = h.upstream.attempts.length;
  const readCount = sdk.reads.length;
  sdk.versions.get(active.version)!.enabled = false;
  assert.equal((await use()).status, 503);
  sdk.versions.delete(active.version);
  assert.equal((await use()).status, 503);
  assert.deepEqual(sdk.reads.slice(readCount).map(r => r.version), [active.version, active.version]);
  assert.equal(h.upstream.attempts.length, before);
});

test("KV-04", async t => {
  const { sdk, h, itemId, versionId, first, use } = await setup(t);
  const before = h.upstream.attempts.length;
  const readCount = sdk.reads.length;
  sdk.faults.readError = "synthetic custody unavailable";
  const failed = await use();
  assert.equal(failed.status, 503);
  assert.equal(failed.json().code, "dependency_unavailable");
  assert.equal(h.upstream.attempts.length, before);
  assert.deepEqual(sdk.reads.slice(readCount).map(r => r.version), [first.version]);
  const items = (await h.operator("/v1/operator/items")).json().items as Record<string, unknown>[];
  assert.equal(items.find(item => item.item_id === itemId)?.active_version_id, versionId);
  sdk.faults.readError = "";
  assert.equal((await use()).status, 200);
  assert.equal(sdk.reads.at(-1)?.version, first.version);
  assert.equal(h.upstream.attempts.length, before + 1);
  assert.ok(h.upstream.attempts.at(-1)?.fixedPath);
});

test("KV-05", async t => {
  const logs: string[] = [];
  for (const method of ["log", "info", "warn", "error", "debug"] as const) {
    t.mock.method(console, method, (...args: unknown[]) => { logs.push(format(...args)); });
  }
  const { sdk, h, first, itemId, grantId, versionId } = await setup(t);
  const requestId = randomUUID();
  const workload = await h.identities.signWorkload();
  const proof = await h.identities.signExercise({ requestId, itemId, grantId, destination: h.upstream.destination });
  const start = Date.now();
  const readCount = sdk.reads.length;
  const success = await h.use(itemId, grantId, { requestId, workload, proof });
  const end = Date.now();
  assert.equal(success.status, 200);
  const reads = sdk.reads.slice(readCount);
  assert.equal(reads.length, 1);
  assert.equal(reads[0]?.name, first.name);
  assert.equal(reads[0]?.version, first.version);
  assert.ok(reads[0]!.at >= start && reads[0]!.at <= end);

  h.upstream.setMode("echo");
  const failedRequestId = randomUUID();
  assert.equal((await h.use(itemId, grantId, { requestId: failedRequestId })).status, 502);
  const unsafeText = "fixture-unsafe-sdk-" + randomUUID();
  sdk.faults.readError = unsafeText + h.secret;
  assert.equal((await h.use(itemId, grantId)).status, 503);
  const audit = (await h.operator("/v1/operator/audit?item_id=" + itemId)).json().items as Record<string, unknown>[];
  const events = audit.filter(e => e.request_id === requestId).reverse();
  assert.deepEqual(events.map(e => [e.action, e.outcome, e.grant_id, e.version_id]), [
    ["use", "admitted", grantId, versionId], ["use", "succeeded", grantId, versionId],
  ]);
  const failed = audit.find(event => event.request_id === failedRequestId && event.outcome === "failed");
  assert.equal(failed?.version_id, versionId);
  assert.ok(Date.parse(String(events[0]?.occurred_at)) <= reads[0]!.at);
  assert.ok(Date.parse(String(events[1]?.occurred_at)) >= reads[0]!.at);
  const db = new DatabaseSync(h.dbPath, { readOnly: true });
  try {
    const evidence = JSON.stringify([h.results, logs, sdk.reads, sdk.writes, db.prepare("SELECT * FROM audit").all()]);
    for (const canary of [h.secret, workload, proof, unsafeText]) assert.equal(evidence.includes(canary), false);
  } finally { db.close(); }
});

test("KV-06", async t => {
  const { sdk, h, first, itemId, grantId, versionId, rotate } = await setup(t);
  sdk.faults.lostWriteResponse = true;
  assert.equal((await rotate(h.replacement)).status, 503);
  assert.equal(sdk.writes.length, 2);
  const copy = join(dirname(h.dbPath), "qualification-restore.db");
  const live = new DatabaseSync(h.dbPath, { readOnly: true });
  try {
    await backup(live, copy);
    assert.equal((await h.operator("/v1/operator/items/" + itemId + "/grants/" + grantId + "/revoke", "POST")).status, 200);
    const tenant = h.identities.ids.tenantId;
    const revoked = live.prepare("SELECT id FROM grants WHERE tenant=? AND item_id=? AND state='revoked'").all(tenant, itemId);
    assert.deepEqual(revoked.map(r => r.id), [grantId]);
    const restored = openStore(copy, Date.now, h.upstream.destination);
    try {
      const active = restored.prepare("SELECT id,backend_version FROM versions WHERE tenant=? AND item_id=? AND state='active'").get(tenant, itemId);
      assert.equal(active?.id, versionId);
      assert.equal(active?.backend_version, first.version);
      const pending = restored.prepare("SELECT id FROM versions WHERE tenant=? AND item_id=? AND state='write_unconfirmed'").all(tenant, itemId);
      assert.equal(pending.length, 1);
      const evidence = restored.prepare("SELECT version_id FROM audit WHERE item_id=? AND action='rotate' AND outcome='unknown'").get(itemId);
      assert.equal(evidence?.version_id, pending[0]!.id);
      assert.equal(restored.prepare("SELECT state FROM grants WHERE id=?").get(grantId)?.state, "active");
      // The recovery operator imports revocations newer than the snapshot before starting the listener.
      for (const row of revoked) revokeGrant(restored, { tenant, itemId, actor: "fixture-recovery", clock: Date.now }, String(row.id));
      assert.equal(restored.prepare("SELECT state FROM grants WHERE id=?").get(grantId)?.state, "revoked");
    } finally { restored.close(); }
  } finally { live.close(); }

  const connector = createStatusConnector(h.upstream.origin, { ca: h.upstream.ca });
  const custody = createKeyVaultCustody({ vaultUrl, readerClientId: randomUUID(), writerClientId: randomUUID() }, sdk.clients);
  const { server } = createOpenPass({ dbPath: copy, operatorOrigin: "http://127.0.0.1", identity: h.identity, custody, connector });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const requestId = randomUUID();
    const proof = await h.identities.signExercise({ requestId, itemId, grantId, destination: connector.destination });
    const counts = [sdk.reads.length, h.upstream.attempts.length];
    const refused = await fetch("http://127.0.0.1:" + address.port + "/v1/agent/uses", {
      method: "POST", signal: AbortSignal.timeout(3000),
      headers: { "Content-Type": "application/json", Authorization: "Bearer " + await h.identities.signWorkload(), "X-OpenPass-Wallet-Proof": proof },
      body: JSON.stringify({ request_id: requestId, item_id: itemId, grant_id: grantId, operation: "service-status" }),
    });
    assert.equal(refused.status, 403);
    assert.deepEqual(await refused.json(), { code: "access_refused", request_id: requestId });
    assert.deepEqual([sdk.reads.length, h.upstream.attempts.length], counts);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close(error => error ? reject(error) : resolve());
      server.closeAllConnections();
    });
  }
});
