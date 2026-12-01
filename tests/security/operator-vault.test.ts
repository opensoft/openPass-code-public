import assert from "node:assert/strict";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { pilot } from "../fixtures/pilot.ts";

test("operator metadata and mutations require an enrolled session and same-origin CSRF proof", { timeout: 8000 }, async t => {
  const h = await pilot();
  t.after(h.close);
  assert.equal((await h.send("/v1/operator/items")).status, 401);
  const nonce = randomUUID();
  for (const override of [{ tenant_id: "other" }, { role: "agent" }, { nonce: "different" }]) {
    await assert.rejects(h.app.openOperatorSession(await h.identities.signOperator({ nonce, ...override }), nonce),
      { name: "IdentityError", message: "identity_invalid" });
  }
  const body = { label: "Synthetic operator item", secret: h.secret };
  assert.equal((await h.operator("/v1/operator/items", "POST", body, { "X-CSRF-Token": "" })).status, 403);
  assert.equal((await h.operator("/v1/operator/items", "POST", body, { Origin: "https://other.invalid" })).status, 403);
  assert.equal(h.custody.writeAttempts.length, 0);
  const response = await h.operator("/v1/operator/items", "POST", body);
  assert.equal(response.status, 201);
  assert.equal(response.text.includes(h.secret), false);
  assert.equal((await h.operator("/v1/operator/audit")).text.includes(h.secret), false);
});

test("operator search, grant reference and cursor bounds match the UI", async t => {
  const h = await pilot();
  t.after(h.close);
  const html = await h.operator("/");
  assert.equal(html.status, 200);
  assert.match(html.text, /<input id="query"[^>]*maxlength="128"/);
  assert.match(html.text, /<input id="issuer-reference"[^>]*maxlength="128"/);

  const limit = "a".repeat(128);
  const over = limit + "a";
  const items = "/v1/operator/items";
  assert.equal((await h.operator(items + "?query=" + limit + "&cursor=" + limit)).status, 200);
  assert.equal((await h.operator(items + "?query=" + over)).status, 400);
  assert.equal((await h.operator(items + "?cursor=" + over)).status, 400);
  assert.equal((await h.operator("/v1/operator/audit?cursor=" + "9".repeat(15))).status, 200);
  assert.equal((await h.operator("/v1/operator/audit?cursor=" + "9".repeat(16))).status, 400);

  const created = await h.operator(items, "POST", { label: "Synthetic API", secret: h.secret });
  assert.equal(created.status, 201);
  const itemId = String(created.json().item_id);
  const grants = items + "/" + itemId + "/grants";
  h.grants.set(limit, await h.identities.signGrant({ itemId, issuerGrantId: limit, destination: h.upstream.destination }));
  assert.equal((await h.operator(grants, "POST", { issuer_grant_reference: over })).status, 400);
  assert.equal((await h.operator(grants, "POST", { issuer_grant_reference: limit })).status, 201);
});
