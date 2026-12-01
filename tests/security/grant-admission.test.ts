import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { pilot } from "../fixtures/pilot.ts";

test("denied workloads and grant exercises produce no custody reads or connector requests", { timeout: 10000 }, async t => {
  const h = await pilot();
  t.after(h.close);
  const { itemId, grantId, issuerGrantId } = await h.enrollAndGrant();
  const attempts = () => [h.custody.readAttempts.length, h.upstream.attempts.length];
  const before = attempts();
  for (const claim of [
    { iss: "https://wrong-issuer.invalid" }, { aud: "other-audience" },
    { sub: "other-workload" }, { tenant_id: "other-tenant" },
    { composition_id: "other-composition" }, { exp: 1 },
  ]) {
    const workload = await h.identities.signWorkload(claim);
    assert.equal((await h.use(itemId, grantId, { workload })).status, 401);
    assert.deepEqual(attempts(), before);
  }

  assert.equal((await h.use(itemId, grantId, { omitProof: true })).status, 403);
  for (const claim of [
    { wallet_ref: "other-wallet" }, { grant_id: "other-assignment" },
    { request_id: randomUUID() }, { destination: "https://wrong.invalid/v1/status" },
    { item_id: "other-item" }, { operation: "other-operation" },
  ]) {
    const requestId = randomUUID();
    const proof = await h.identities.signExercise({ itemId, grantId, requestId, destination: h.upstream.destination }, claim);
    assert.equal((await h.use(itemId, grantId, { requestId, proof })).status, 403);
    assert.deepEqual(attempts(), before);
  }

  const sign = (overrides = {}) =>
    h.identities.signGrant({ itemId, issuerGrantId, destination: h.upstream.destination }, overrides);
  for (const claim of [
    { environment: "wrong-environment" }, { destination: "https://wrong.invalid/v1/status" },
    { composition_id: "other-composition" }, { exp: 1 },
  ]) {
    h.grants.set(issuerGrantId, await sign(claim));
    assert.equal((await h.use(itemId, grantId)).status, 403);
    assert.deepEqual(attempts(), before);
  }
  h.grants.delete(issuerGrantId);
  assert.equal((await h.use(itemId, grantId)).status, 403);
  h.grants.set(issuerGrantId, await sign());
  h.grantResolution.available = false;
  assert.equal((await h.use(itemId, grantId)).status, 503);
  assert.deepEqual(attempts(), before);
  h.grantResolution.available = true;
  const unknownItem = "synthetic-unknown-item";
  const unknownGrant = "synthetic-unknown-grant";
  const badReference = await h.use(unknownItem, unknownGrant);
  assert.equal(badReference.status, 403);
  const audit = (await h.operator("/v1/operator/audit")).json().items as Record<string, unknown>[];
  const denial = audit.find(event => event.request_id === badReference.json().request_id);
  assert.equal(denial?.item_id, null);
  assert.equal(denial?.grant_id, null);
  assert.equal(JSON.stringify(audit).includes(unknownItem), false);
  assert.equal(JSON.stringify(audit).includes(unknownGrant), false);
  assert.deepEqual(attempts(), before);
  assert.equal((await h.use(itemId, grantId)).status, 200);
});
