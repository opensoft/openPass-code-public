import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { get } from "node:https";
import { text } from "node:stream/consumers";
import { test } from "node:test";
import { createLocalJWKSet, jwtVerify } from "jose";
import { createCustodyFixture } from "./custody.ts";
import { createIdentityFixture } from "./identity.ts";
import { startStatusUpstream } from "./status-upstream.ts";

test("the signed grant and holder exercise require separate public keys", async () => {
  const fixture = await createIdentityFixture();
  const { ids } = fixture;
  const itemId = "item-synthetic";
  const grantId = "assignment-synthetic";
  const issuerGrantId = "issuer-grant-synthetic";
  const requestId = randomUUID();
  const destination = "https://status.openpass.invalid/v1/status";
  const grant = await fixture.signGrant({ itemId, issuerGrantId, destination });
  const proof = await fixture.signExercise({ itemId, grantId, requestId, destination });
  const workload = await fixture.signWorkload();
  const operator = await fixture.signOperator();
  const grantKey = createLocalJWKSet(fixture.grantJwks);
  const walletKey = createLocalJWKSet(fixture.walletJwks);
  const options = { algorithms: ["ES256"], audience: ids.brokerAudience };
  const [verifiedGrant, verifiedProof, verifiedWorkload, verifiedOperator] = await Promise.all([
    jwtVerify(grant, grantKey, { ...options, issuer: ids.grantIssuer, subject: ids.holderRef }),
    jwtVerify(proof, walletKey, { ...options, issuer: ids.walletRef, subject: ids.holderRef }),
    jwtVerify(workload, createLocalJWKSet(fixture.workloadJwks), { ...options, issuer: ids.workloadIssuer }),
    jwtVerify(operator, createLocalJWKSet(fixture.operatorJwks), { ...options, audience: ids.operatorAudience }),
  ]);
  assert.deepEqual(verifiedGrant.payload.grant, {
    schema_version: 1,
    kind: "xfactory_wallet_grant",
    grant_id: issuerGrantId,
    audience: { wallet_ref: ids.walletRef, holder_ref: ids.holderRef },
    scope: { acts: ["service-status"], objects: [itemId], authority_tier: "attest" },
    expires_at: new Date(Number(verifiedGrant.payload.exp) * 1000).toISOString(),
    state: "active",
  });
  assert.equal(verifiedProof.payload.request_id, requestId);
  assert.equal(verifiedProof.payload.grant_id, grantId);
  assert.equal(verifiedProof.payload.destination, destination);
  assert.equal(verifiedWorkload.payload.sub, ids.workloadSubject);
  assert.equal(verifiedOperator.payload.sub, ids.operatorSubject);
  await assert.rejects(jwtVerify(proof, grantKey, options));
  await assert.rejects(jwtVerify(workload, walletKey, options));
  for (const { keys } of [fixture.walletJwks, fixture.grantJwks, fixture.workloadJwks, fixture.operatorJwks]) {
    assert.equal(keys.length, 1);
    assert.equal(keys[0]?.d, undefined);
  }
});

test("the disposable HTTPS upstream serves the authenticated fixed read and controlled failures", async t => {
  const token = `canary-${randomUUID()}`;
  const upstream = await startStatusUpstream({ tokens: [token] });
  t.after(() => upstream.close());

  function statusRequest(options: { authorized?: boolean; ca?: Buffer; signal?: AbortSignal } = {}) {
    return new Promise<{ statusCode: number | undefined; body: string; location: string | undefined }>(
      (resolve, reject) => {
        const request = get(upstream.destination, {
          ca: options.ca,
          signal: options.signal,
          headers: options.authorized === false ? undefined : { authorization: `Bearer ${token}` },
        }, response => {
          text(response).then(body => resolve({
            statusCode: response.statusCode,
            body,
            location: response.headers.location,
          }), reject);
        });
        request.on("error", reject);
      },
    );
  }

  await assert.rejects(statusRequest(), { code: "DEPTH_ZERO_SELF_SIGNED_CERT" });
  assert.equal((await statusRequest({ ca: upstream.ca, authorized: false })).statusCode, 401);
  assert.equal((await statusRequest({ ca: upstream.ca })).body, '{"status":"ready"}');
  upstream.setStatus("degraded");
  assert.equal((await statusRequest({ ca: upstream.ca })).body, '{"status":"degraded"}');
  upstream.setMode("redirect");
  assert.equal((await statusRequest({ ca: upstream.ca })).location, "/redirect-target");
  upstream.setMode("echo");
  assert.equal((await statusRequest({ ca: upstream.ca })).body, JSON.stringify({ status: token }));
  upstream.setMode("malformed");
  assert.equal((await statusRequest({ ca: upstream.ca })).body, "{");

  upstream.setMode("hold");
  const held = upstream.waitForAttempt();
  const heldRequest = statusRequest({ ca: upstream.ca });
  assert.equal((await held).authenticated, true);
  upstream.releaseHeld();
  assert.equal((await heldRequest).body, '{"status":"degraded"}');

  upstream.setMode("timeout");
  const controller = new AbortController();
  const observed = upstream.waitForAttempt();
  const pending = statusRequest({ ca: upstream.ca, signal: controller.signal });
  assert.equal((await observed).fixedPath, true);
  controller.abort();
  await assert.rejects(pending, { name: "AbortError" });
  assert.equal(upstream.attempts.length, 8);
  assert.equal(upstream.attempts.filter(attempt => attempt.authenticated).length, 7);
  assert.equal(JSON.stringify(upstream.attempts).includes(token), false);
});

test("synthetic custody retrieves exact versions and exposes outage and disable controls", async () => {
  const custody = createCustodyFixture();
  const firstValue = randomUUID();
  const secondValue = randomUUID();
  const first = await custody.writer.write("item-synthetic", firstValue);
  const second = await custody.writer.write("item-synthetic", secondValue);
  assert.notEqual(first, second);
  assert.equal(await custody.reader.read("item-synthetic", first), firstValue);
  custody.setVersionEnabled("item-synthetic", first, false);
  await assert.rejects(custody.reader.read("item-synthetic", first), { code: "disabled" });
  assert.equal(await custody.reader.read("item-synthetic", second), secondValue);
  custody.setReadUnavailable(true);
  await assert.rejects(custody.reader.read("item-synthetic", second), { code: "unavailable" });
  assert.equal(JSON.stringify(custody.writeAttempts).includes(firstValue), false);
});
