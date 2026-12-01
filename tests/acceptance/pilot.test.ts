import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { pilot } from "../fixtures/pilot.ts";

test("synthetic MVP: human enrollment, wallet delegation, read, rotate, revoke and audit", { timeout: 12000 }, async t => {
  const h = await pilot({ useKeyVaultAdapter: true });
  t.after(h.close);
  const page = await h.operator("/");
  assert.equal(page.status, 200);
  assert.match(page.text, /operator\.js/);
  assert.match(page.headers.get("content-security-policy") ?? "", /script-src 'self'/);
  assert.equal((await h.send("/assets/operator.js")).status, 200);

  const { itemId, versionId, grantId } = await h.enrollAndGrant();
  const items = (await h.operator("/v1/operator/items?query=Synthetic")).json().items as Record<string, unknown>[];
  assert.deepEqual(items.map(item => item.item_id), [itemId]);
  assert.equal(h.custody.writeAttempts.length, 1);
  const itemPath = `/v1/operator/items/${itemId}`;
  const listed = (await h.operator(itemPath + "/grants")).json().items as Record<string, unknown>[];
  assert.equal(listed[0]?.grant_id, grantId);
  const baseline = h.upstream.attempts.length;
  const ids = [];
  for (let run = 0; run < 3; run++) {
    const requestId = run === 0 ? randomUUID().toUpperCase() : randomUUID();
    ids.push(requestId.toLowerCase());
    const result = await h.use(itemId, grantId, { requestId });
    assert.equal(result.status, 200);
    assert.deepEqual(result.json(), { request_id: requestId.toLowerCase(), status: "ready" });
  }
  assert.equal(h.upstream.attempts.length - baseline, 3);
  for (const attempt of h.upstream.attempts) {
    assert.equal(attempt.method, "GET");
    assert.equal(attempt.fixedPath, true);
    assert.equal(attempt.authenticated, true);
  }
  const replay = await h.use(itemId, grantId, { requestId: ids[0] });
  assert.equal(replay.status, 409);
  assert.equal(h.upstream.attempts.length - baseline, 3);

  const deniedRotation = await h.operator(itemPath + "/rotations", "POST",
    { expected_version_id: versionId, secret: "synthetic-invalid-version" });
  assert.equal(deniedRotation.status, 502);
  assert.equal((await h.use(itemId, grantId)).status, 200);
  assert.equal(h.custody.readAttempts.at(-1)?.version, h.custody.readAttempts[0]?.version);
  const rotated = await h.operator(itemPath + "/rotations", "POST", {
    expected_version_id: versionId, secret: h.replacement,
  });
  assert.equal(rotated.status, 200);
  assert.notEqual(rotated.json().active_version_id, versionId);
  const newBackendVersion = h.custody.readAttempts.at(-1)?.version;
  assert.notEqual(newBackendVersion, h.custody.readAttempts[0]?.version);
  assert.equal((await h.use(itemId, grantId)).status, 200);
  assert.equal(h.custody.readAttempts.at(-1)?.version, newBackendVersion);

  for (const mode of ["echo", "redirect", "malformed", "timeout"] as const) {
    h.upstream.setMode(mode);
    const result = await h.use(itemId, grantId);
    assert.equal(result.status, 502);
    assert.deepEqual(Object.keys(result.json()).sort(), ["code", "request_id"]);
    assert.equal(result.json().code, "upstream_failure");
  }

  h.upstream.setMode("hold");
  const attempt = h.upstream.waitForAttempt();
  const admitted = h.use(itemId, grantId);
  await attempt;
  assert.equal((await h.operator(itemPath + "/grants/" + grantId + "/revoke", "POST")).status, 200);
  const before = [h.custody.readAttempts.length, h.upstream.attempts.length];
  assert.equal((await h.use(itemId, grantId)).status, 403);
  assert.deepEqual([h.custody.readAttempts.length, h.upstream.attempts.length], before);
  h.upstream.releaseHeld();
  assert.equal((await admitted).status, 200);

  const audit = (await h.operator("/v1/operator/audit?item_id=" + itemId)).json().items as Record<string, unknown>[];
  for (const id of ids) {
    const success = audit.find(row => row.request_id === id && row.outcome === "succeeded");
    assert.equal(success?.grant_id, grantId);
    assert.equal(success?.actor_id, h.identities.ids.holderRef);
  }
  assert.ok(audit.some(row => row.action === "rotate" && row.outcome === "failed"));
  assert.ok(audit.some(row => row.action === "revoke" && row.outcome === "succeeded"));
  assert.ok(audit.some(row => row.action === "use" && row.outcome === "denied"));
  for (const value of [h.secret, h.replacement, "synthetic-invalid-version"]) {
    assert.equal(h.results.some(text => text.includes(value)), false);
    for (const suffix of ["", "-wal"]) {
      const data = await readFile(h.dbPath + suffix);
      assert.equal(data.includes(value), false);
    }
  }
});
