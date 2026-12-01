import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { test } from "node:test";
import { decodeJwt } from "jose";
import type { JWTPayload } from "jose";
import { createIdentityVerifier, IdentityError } from "../../src/auth/index.ts";
import type { IdentityReason } from "../../src/auth/index.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";

const destination = "https://status.openpass.invalid/v1/status";
const itemId = "item-synthetic";
const grantId = "assignment-synthetic";
const issuerGrantId = "issued-synthetic";
const reference = "ref-synthetic";
const start = Date.UTC(2026, 0, 1);
const iat = start / 1000;

async function setup() {
  let now = start;
  const clock = () => now;
  const fixture = await createIdentityFixture(clock);
  const config = { ...fixture.ids, ...fixture };
  let current: string | null = await fixture.signGrant({ itemId, issuerGrantId, destination });
  let unavailable = false;
  const reads: string[] = [];
  const verifier = createIdentityVerifier(config, async ref => {
    reads.push(ref);
    if (unavailable) throw new Error("opaque resolver failure");
    return ref === reference ? current : null;
  }, clock);
  const request = { requestId: randomUUID(), itemId, grantId, operation: "service-status", destination };
  return { config, fixture, request, verifier, reads, setNow: (value: number) => { now = value; },
    setCurrent: (value: string | null) => { current = value; }, outage: () => { unavailable = true; } };
}

function refuses(promise: Promise<unknown>, reason: IdentityReason) {
  return assert.rejects(promise, (err: unknown) => err instanceof IdentityError && err.reason === reason
    && err.message === reason);
}

test("operator sessions and workloads are authenticated independently against enrolled claims", async () => {
  const { config, fixture, verifier } = await setup();
  const valid = await fixture.signOperator({ nonce: "browser-challenge" });
  assert.deepEqual(await verifier.verifyOperator(valid, "browser-challenge"), {
    tenantId: config.tenantId, subject: config.operatorSubject, role: config.operatorRole,
    expiresAt: start + 300_000,
  });
  await refuses(verifier.verifyOperator(valid, "different-challenge"), "identity_invalid");
  await refuses(verifier.verifyOperator(await fixture.signOperator(), "browser-challenge"), "identity_invalid");
  for (const claims of [
    { iss: "different" }, { sub: "different" }, { aud: config.brokerAudience },
    { aud: [config.operatorAudience, "other"] }, { role: "another-role" }, { tenant_id: "other" },
    { iat: undefined }, { exp: undefined }, { iat: iat + 1 }, { exp: iat }, { nbf: iat + 1 },
  ]) {
    await refuses(verifier.verifyOperator(await fixture.signOperator(claims)), "identity_invalid");
  }
  assert.deepEqual(await verifier.verifyWorkload(await fixture.signWorkload()), {
    tenantId: config.tenantId, subject: config.workloadSubject, holderRef: config.holderRef,
    walletRef: config.walletRef, compositionId: config.compositionId, expiresAt: start + 300_000,
  });
  for (const claims of [
    { iss: "different" }, { sub: "different" }, { aud: [config.brokerAudience] },
    { tenant_id: "other" }, { composition_id: "different-composition" }, { composition_id: undefined },
    { iat: iat + 0.5 }, { exp: 1e100 },
  ]) {
    await refuses(verifier.verifyWorkload(await fixture.signWorkload(claims)), "identity_invalid");
  }
  // Valid workload-shaped claims signed by the operator are outside the workload trust boundary.
  await refuses(verifier.verifyWorkload(await fixture.signOperator({
    iss: config.workloadIssuer, sub: config.workloadSubject, aud: config.brokerAudience,
    composition_id: config.compositionId,
  })), "identity_invalid");
  await refuses(verifier.verifyOperator("x".repeat(16_385)), "identity_invalid");
});

test("relabeling an enrolled public key cannot cross trust roles", async () => {
  const { config } = await setup();
  const walletJwks = { keys: config.grantJwks.keys.map(k => ({ ...k, kid: "wallet-key" })) };
  assert.throws(() => createIdentityVerifier({ ...config, walletJwks }, async () => null),
    /shared_identity_key/);
});

test("grants follow the authoritative source and the exact pilot scope", async () => {
  const { config, fixture, verifier, reads, setCurrent, outage } = await setup();
  const verify = () => verifier.verifyGrant(reference, itemId, destination, issuerGrantId);
  const args = { itemId, issuerGrantId, destination };
  const original = await fixture.signGrant(args);
  const body = decodeJwt(original).grant as {
    schema_version: number; kind: string; grant_id: string; expires_at: string; state: string;
    audience: { wallet_ref: string; holder_ref: string };
    scope: { acts: string[]; objects: string[]; authority_tier: string };
  };
  assert.deepEqual(await verify(), {
    issuerGrantId, tenantId: config.tenantId, holderRef: config.holderRef, walletRef: config.walletRef,
    compositionId: config.compositionId, operation: "service-status", itemId, destination,
    environment: config.environment, audience: config.brokerAudience, expiresAt: start + 300_000,
  });
  for (const patch of [
    { schema_version: 2 }, { kind: "other" }, { grant_id: "replacement" }, { grant_id: "" },
    { state: "revoked" }, { parent_grant_id: "ancestor" }, { audience: { ...body.audience, holder_ref: "other" } },
    { audience: { ...body.audience, wallet_ref: "other" } }, { scope: { ...body.scope, acts: [] } },
    { scope: { ...body.scope, acts: ["service-status", "other"] } },
    { scope: { ...body.scope, objects: [itemId, "other"] } }, { scope: { ...body.scope, objects: ["other"] } },
    { scope: { ...body.scope, authority_tier: "delegate" } }, { scope: { ...body.scope, unknown: {} } },
    { expires_at: new Date(start).toISOString() }, { expires_at: "2026-02-31T06:00:00Z" },
    { expires_at: "tomorrow" },
  ]) {
    setCurrent(await fixture.signGrant(args, { grant: { ...body, ...patch } }));
    await refuses(verify(), "grant_invalid");
  }
  for (const claims of [
    { iss: "different" }, { sub: "different" }, { aud: [config.brokerAudience, "other"] },
    { tenant_id: "other" }, { environment: "other" }, { destination: destination + "?q" },
    { composition_id: "other" }, { exp: iat },
  ]) {
    setCurrent(await fixture.signGrant(args, claims));
    await refuses(verify(), "grant_invalid");
  }
  setCurrent(await fixture.signGrant(args, { grant: { ...body, expires_at: new Date(start + 8_000).toISOString() } }));
  assert.equal((await verify()).expiresAt, start + 8_000);
  setCurrent(await fixture.signGrant(args, { exp: iat + 2 }));
  assert.equal((await verify()).expiresAt, start + 2_000);
  setCurrent(null);
  await refuses(verify(), "grant_invalid");
  outage();
  await refuses(verify(), "grant_source_unavailable");
  assert.ok(reads.length > 2 && reads.every(ref => ref === reference));
});

test("wallet proof authenticates every request binding and expires within sixty seconds", async () => {
  const { config, fixture, request, verifier, setNow } = await setup();
  const verify = (token?: string) => verifier.verifyExercise(token, request);
  await refuses(verify(), "proof_missing");
  await refuses(verify(""), "proof_invalid");
  const proof = await fixture.signExercise(request, { exp: iat + 60 });
  assert.deepEqual(await verify(proof), { expiresAt: start + 60_000 });
  const claims: JWTPayload[] = [
    { iss: "other" }, { sub: "other" }, { aud: [config.brokerAudience] }, { tenant_id: "other" },
    { wallet_ref: "other" }, { composition_id: "other" }, { grant_id: issuerGrantId }, { item_id: "other" },
    { operation: "other" }, { request_id: randomUUID() }, { destination: destination + "/" },
    { iat: iat + 1 }, { exp: iat + 61 }, { iat: iat - 60, exp: iat + 1 },
  ];
  for (const overrides of claims) {
    await refuses(verify(await fixture.signExercise(request, overrides)), "proof_invalid");
  }
  const invalidRequest = { ...request, requestId: "invalid" };
  await refuses(verifier.verifyExercise(await fixture.signExercise(invalidRequest), invalidRequest), "proof_invalid");
  await refuses(verify(await fixture.signWorkload(decodeJwt(proof))), "proof_invalid");
  setNow(start + 60_000);
  await refuses(verify(proof), "proof_invalid");
});

test("a stalled grant lookup aborts and fails closed even when the resolver never settles", async t => {
  const { config } = await setup();
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let signal: AbortSignal | undefined;
  const verifier = createIdentityVerifier(config, (_reference, lookupSignal) => {
    signal = lookupSignal;
    return new Promise(() => {});
  });
  const result = verifier.verifyGrant(reference, itemId, destination, issuerGrantId);
  assert.ok(signal);
  assert.equal(signal.aborted, false);
  t.mock.timers.tick(2_000);
  await assert.rejects(result, { code: "dependency_unavailable", reason: "grant_source_unavailable" });
  assert.equal(signal.aborted, true);
});
