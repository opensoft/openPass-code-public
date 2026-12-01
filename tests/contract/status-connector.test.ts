import assert from "node:assert/strict";
import test from "node:test";
import { createStatusConnector } from "../../src/connector/status.ts";
import { startStatusUpstream } from "../fixtures/status-upstream.ts";

test("status connector refuses unexpected responses without forwarding a token or redirect", { timeout: 8000 }, async t => {
  const token = "synthetic-connector-canary";
  const upstream = await startStatusUpstream({ tokens: [token] });
  t.after(upstream.close);
  const connector = createStatusConnector(upstream.origin, { ca: upstream.ca, timeoutMs: 200 });
  assert.equal(await connector.read(token), "ready");
  for (const mode of ["echo", "redirect", "malformed", "oversized", "timeout"] as const) {
    upstream.setMode(mode);
    await assert.rejects(connector.read(token), { name: "Problem", message: "upstream_failure" });
  }
  assert.equal(upstream.attempts.length, 6);
  for (const attempt of upstream.attempts) {
    assert.equal(attempt.fixedPath, true);
    assert.equal(attempt.authenticated, true);
    assert.equal(attempt.headerNames.includes("cookie"), false);
    assert.equal(attempt.headerNames.includes("x-openpass-wallet-proof"), false);
  }
});
