import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import { openStore } from "../../src/storage/store.ts";
import { admitUse } from "../../src/policy/admit-use.ts";
import { pilot } from "../fixtures/pilot.ts";

test("concurrent rotation selects one version and disabling the item stops later admissions", { timeout: 10000 }, async t => {
  const h = await pilot();
  t.after(h.close);
  const { itemId, versionId, grantId } = await h.enrollAndGrant();
  const itemPath = `/v1/operator/items/${itemId}`;
  const next = "synthetic-concurrent-" + randomUUID();
  h.upstream.allowToken(next);
  const run = (secret: string) => h.operator(itemPath + "/rotations", "POST", { expected_version_id: versionId, secret });
  const [r1, r2] = await Promise.all([run(next), run(h.replacement)]);
  assert.deepEqual([r1.status, r2.status].sort(), [200, 409]);
  const selected = (r1.status === 200 ? r1 : r2).json().active_version_id;
  assert.notEqual(selected, versionId);
  assert.equal((await h.use(itemId, grantId)).status, 200);
  assert.equal((await h.operator(itemPath + "/disable", "POST")).status, 200);
  const attempts = h.upstream.attempts.length;
  const reads = h.custody.readAttempts.length;
  assert.equal((await h.use(itemId, grantId)).status, 403);
  assert.equal(h.upstream.attempts.length, attempts);
  assert.equal(h.custody.readAttempts.length, reads);
});

test("a committed admission survives abrupt process exit and cannot dispatch again", { timeout: 10000 }, async t => {
  const h = await pilot();
  t.after(h.close);
  const { itemId, versionId, grantId, issuerGrantId } = await h.enrollAndGrant();
  const { ids } = h.identities;
  const requestId = randomUUID();
  const context = { tenant: ids.tenantId, actor: ids.holderRef, requestId, itemId, grantId };
  const grant = { holderRef: ids.holderRef, compositionId: ids.compositionId, issuerGrantId };
  const program = `
    import { openStore } from ${JSON.stringify(new URL("../../src/storage/store.ts", import.meta.url).href)};
    import { admitUse } from ${JSON.stringify(new URL("../../src/policy/admit-use.ts", import.meta.url).href)};
    const [path, context, grant] = process.argv.slice(1);
    const db = openStore(path);
    admitUse(db, {...JSON.parse(context),clock:Date.now}, JSON.parse(grant), [Date.now()+25000]);
    process.kill(process.pid, "SIGKILL");
  `;
  const started = h.upstream.attempts.length;
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", program,
    h.dbPath, JSON.stringify(context), JSON.stringify(grant)], { timeout: 4000, encoding: "utf8" });
  assert.ifError(child.error);
  if (process.platform === "win32") {
    // Windows reports forced process termination as an exit code.
    assert.equal(child.status, 1, child.stderr);
  } else {
    assert.equal(child.signal, "SIGKILL", child.stderr);
  }
  const reopened = openStore(h.dbPath);
  try {
    const status = reopened.prepare("SELECT state FROM uses WHERE tenant=? AND request_id=?").get(ids.tenantId, requestId);
    assert.equal(status?.state, "unknown");
    assert.throws(() => admitUse(reopened, { ...context, clock: Date.now }, grant, [Date.now() + 25000]), {
      message: "conflict",
    });
    const audit = reopened.prepare("SELECT outcome,version_id FROM audit WHERE tenant=? AND request_id=? ORDER BY seq")
      .all(ids.tenantId, requestId);
    assert.deepEqual(audit.map(event => [event.outcome, event.version_id]), [
      ["admitted", versionId], ["unknown", versionId], ["denied", null],
    ]);
  } finally {
    reopened.close();
  }
  assert.equal(h.upstream.attempts.length, started);
});

test("the scoped fixture can retry a confirmed first enrollment failure on the original item", async t => {
  const name = "test-scoped-enrollment";
  const h = await pilot({ enrollmentSecretName: name });
  t.after(h.close);
  const enroll = (secret: string) => h.operator("/v1/operator/items", "POST", { label: "Synthetic API", secret });
  assert.equal((await enroll("synthetic-rejected")).status, 502);

  const staged = (await h.operator("/v1/operator/items")).json().items as Record<string, unknown>[];
  assert.equal(staged.length, 1);
  assert.equal(staged[0]?.status, "staged");
  assert.equal(staged[0]?.active_version_id, null);

  const retries = await Promise.all([enroll(h.secret), enroll(h.secret)]);
  assert.deepEqual(retries.map(result => result.status).sort(), [201, 409]);
  const recovered = retries.find(result => result.status === 201)?.json();
  assert.equal(recovered?.item_id, staged[0]?.item_id);
  assert.equal(recovered?.status, "active");
  assert.equal((await enroll(h.secret)).status, 409);
  assert.deepEqual(h.custody.writeAttempts.map(attempt => attempt.secretName), [name, name]);

  const audit = (await h.operator("/v1/operator/audit")).json().items as Record<string, unknown>[];
  const failed = audit.find(event => event.action === "enroll" && event.outcome === "failed");
  assert.equal(failed?.item_id, recovered?.item_id);
  assert.equal(typeof failed?.version_id, "string");
  assert.notEqual(failed?.version_id, recovered?.active_version_id);
});

test("an unconfirmed first write blocks re-enrollment of the scoped fixture", async t => {
  const h = await pilot({ enrollmentSecretName: "test-scoped-enrollment" });
  t.after(h.close);
  const body = { label: "Synthetic API", secret: h.secret };
  h.custody.setWriteUnavailable(true);
  assert.equal((await h.operator("/v1/operator/items", "POST", body)).status, 503);
  h.custody.setWriteUnavailable(false);
  assert.equal((await h.operator("/v1/operator/items", "POST", body)).status, 409);
  assert.equal(h.custody.writeAttempts.length, 1);
});

test("stored connector binding survives reopen and rejects a changed destination", async t => {
  const h = await pilot();
  t.after(h.close);
  assert.throws(() => openStore(h.dbPath, Date.now, "https://different.invalid/v1/status"), {
    message: "Connector binding differs from the stored destination",
  });
  openStore(h.dbPath, Date.now, h.upstream.destination).close();
});

test("an unresolved custody write retains the selected version and a correlated audit record", async t => {
  const h = await pilot();
  t.after(h.close);
  const { itemId, versionId, grantId } = await h.enrollAndGrant();
  h.custody.setWriteUnavailable(true);
  const result = await h.operator(`/v1/operator/items/${itemId}/rotations`, "POST", {
    expected_version_id: versionId, secret: h.replacement,
  });
  assert.equal(result.status, 503);
  h.custody.setWriteUnavailable(false);
  assert.equal((await h.use(itemId, grantId)).status, 200);
  const audit = (await h.operator("/v1/operator/audit?item_id=" + itemId)).json().items as Record<string, unknown>[];
  const unresolved = audit.find(event => event.action === "rotate" && event.outcome === "unknown");
  const stage = audit.find(event => event.action === "rotate" && event.outcome === "admitted");
  assert.equal(typeof unresolved?.version_id, "string");
  assert.equal(unresolved?.version_id, stage?.version_id);
  assert.notEqual(unresolved?.version_id, versionId);
});
