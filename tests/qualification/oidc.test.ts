import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { performance } from "node:perf_hooks";
import { test } from "node:test";
import { decodeJwt } from "jose";
import type { JWTPayload } from "jose";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { signWithWrongAlgorithm } from "../fixtures/oidc-issuer.ts";
import { oidcPilot, sessionCookieName, transactionCookieName } from "../fixtures/oidc.ts";

type Pilot = Awaited<ReturnType<typeof oidcPilot>>;
type Reply = Awaited<ReturnType<Pilot["send"]>>;

function sessionCookie(reply: Reply) {
  return reply.headers.getSetCookie().find(value => value.startsWith(sessionCookieName + "="));
}

function expectRejected(reply: Reply, expected: 401 | 503) {
  assert.equal(reply.status, expected);
  assert.equal(sessionCookie(reply), undefined);
  assert.equal(reply.headers.get("location"), null);
  assert.match(reply.headers.get("cache-control") ?? "", /no-store/);
  const body = JSON.parse(reply.body);
  assert.deepEqual(Object.keys(body).sort(), ["code", "request_id"]);
  assert.equal(body.code, expected === 401 ? "unauthenticated" : "dependency_unavailable");
  assert.match(body.request_id, /^[a-f0-9-]{36}$/i);
}

function cookiePair(cookie: string) {
  return cookie.split(";", 1)[0]!;
}

function checkNoArtifacts(pilot: Pilot, extra: readonly string[] = []) {
  const observed = [...pilot.observedBodies, ...pilot.observedSafeHeaders, ...extra].join("\n");
  for (const value of pilot.issuer.artifacts) {
    assert.ok(!observed.includes(value), "An OIDC artifact appeared outside its protocol exchange");
  }
  assert.ok(!observed.includes(pilot.secret), "The disposable credential appeared in an application response");
}

test("OIDC-01 authenticates with a one-time HTTPS code exchange and a bounded Strict session", async t => {
  const now = Math.floor(Date.now() / 1000) * 1000;
  const pilot = await oidcPilot({ clock: () => now });
  t.after(pilot.close);
  pilot.issuer.setClaims({ exp: now / 1000 + 3600, azp: pilot.issuer.clientId });
  const unauthorized = await pilot.send("/");
  assert.equal(unauthorized.status, 401);
  assert.match(unauthorized.body, /href="\/auth\/login"/);

  const flow = await pilot.roundTrip();
  const params = flow.authorization.searchParams;
  assert.equal(params.get("client_id"), pilot.issuer.clientId);
  assert.equal(params.get("code_challenge_method"), "S256");
  assert.equal(params.get("redirect_uri"), pilot.origin + "/auth/callback");
  assert.ok(/^[A-Za-z0-9_-]{43}$/.test(params.get("state") ?? ""));
  assert.ok(/^[A-Za-z0-9_-]{43}$/.test(params.get("nonce") ?? ""));
  assert.ok(/^[A-Za-z0-9_-]{43}$/.test(params.get("code_challenge") ?? ""));
  for (const attribute of ["Secure", "HttpOnly", "SameSite=Lax", "Path=/", "Max-Age=300"]) {
    assert.ok(flow.cookie.includes("; " + attribute), "Missing correlation cookie attribute " + attribute);
  }

  const callback = await pilot.finish(flow.callback, flow.transaction);
  assert.equal(callback.status, 303);
  assert.equal(callback.headers.get("location"), "/auth/complete");
  const completion = await pilot.send("/auth/complete");
  assert.equal(completion.status, 200);
  assert.match(completion.body, /href="\/"[^>]*>Continue/);
  assert.match(completion.headers.get("cache-control") ?? "", /no-store/);
  assert.deepEqual(pilot.issuer.tokenAttempts, [{ validPkce: true }]);
  const cookie = sessionCookie(callback);
  assert.ok(cookie, "The callback must set an operator session");
  for (const attribute of ["Secure", "HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=900"]) {
    assert.ok(cookie.includes("; " + attribute), "Missing session cookie attribute " + attribute);
  }
  const cleared = callback.headers.getSetCookie().find(value => value.startsWith(transactionCookieName + "="));
  assert.ok(cleared?.includes("; Max-Age=0"), "The completed login must clear correlation");
  const session = cookiePair(cookie);
  pilot.issuer.artifacts.add(flow.transaction.split("=")[1]!);
  pilot.issuer.artifacts.add(session.split("=")[1]!);

  const page = await pilot.send("/", { headers: { Cookie: session } });
  assert.equal(page.status, 200);
  assert.match(page.body, /<h1>Operator vault<\/h1>/);
  const csrf = /<meta name="csrf-token" content="([A-Za-z0-9_-]{43})">/.exec(page.body)?.[1];
  assert.ok(csrf, "A protected page must supply a session-bound CSRF token");
  const enrollment = {
    method: "POST",
    body: JSON.stringify({ label: "OIDC qualification credential", secret: pilot.secret }),
  };
  const headers = { Cookie: session, Origin: pilot.origin, "Content-Type": "application/json" };
  assert.equal((await pilot.send("/v1/operator/items", { ...enrollment, headers })).status, 403);
  const crossOrigin = { ...headers, Origin: pilot.issuer.issuer, "X-CSRF-Token": csrf };
  assert.equal((await pilot.send("/v1/operator/items", { ...enrollment, headers: crossOrigin })).status, 403);
  const valid = { ...headers, "X-CSRF-Token": csrf };
  assert.equal((await pilot.send("/v1/operator/items", { ...enrollment, headers: valid })).status, 201);
  assert.equal(pilot.custody.writeAttempts.length, 1);
  assert.equal(pilot.upstream.attempts.length, 1);
  const listed = await pilot.send("/v1/operator/items", { headers: { Cookie: session } });
  assert.equal(listed.status, 200);
  assert.equal(JSON.parse(listed.body).items[0].label, "OIDC qualification credential");
  checkNoArtifacts(pilot);
});

test("OIDC-02 rejects missing, mismatched, expired and replayed browser transactions before exchange", async t => {
  let now = Date.now();
  const pilot = await oidcPilot({ clock: () => now });
  t.after(pilot.close);

  await t.test("missing transaction cookie and a callback in a different browser", async () => {
    const first = await pilot.roundTrip();
    const second = await pilot.begin();
    expectRejected(await pilot.finish(first.callback), 401);
    expectRejected(await pilot.finish(first.callback, second.transaction), 401);
    const wrongState = new URL(first.callback);
    wrongState.searchParams.set("state", randomUUID());
    expectRejected(await pilot.finish(wrongState, first.transaction), 401);
    const duplicateState = new URL(first.callback);
    duplicateState.searchParams.append("state", duplicateState.searchParams.get("state")!);
    expectRejected(await pilot.finish(duplicateState, first.transaction), 401);
    assert.equal(pilot.issuer.tokenAttempts.length, 0);
  });

  await t.test("expired transaction, callback issuer mix-up, and unsolicited assertion", async () => {
    const expired = await pilot.roundTrip();
    now += 300_001;
    expectRejected(await pilot.finish(expired.callback, expired.transaction), 401);
    const mixUp = await pilot.roundTrip();
    mixUp.callback.searchParams.set("iss", "https://unexpected.openpass.invalid");
    expectRejected(await pilot.finish(mixUp.callback, mixUp.transaction), 401);
    const unsolicited = await pilot.roundTrip();
    unsolicited.callback.searchParams.set("id_token", "unsolicited-synthetic-assertion");
    expectRejected(await pilot.finish(unsolicited.callback, unsolicited.transaction), 401);
    assert.equal(pilot.issuer.tokenAttempts.length, 0);
  });

  await t.test("parallel callback reuse produces one exchange and one session", async () => {
    const flow = await pilot.roundTrip();
    const replies = await Promise.all([
      pilot.finish(flow.callback, flow.transaction), pilot.finish(flow.callback, flow.transaction),
    ]);
    assert.deepEqual(replies.map(reply => reply.status).sort(), [303, 401]);
    assert.equal(replies.filter(reply => !!sessionCookie(reply)).length, 1);
    expectRejected(await pilot.finish(flow.callback, flow.transaction), 401);
    assert.equal(pilot.issuer.tokenAttempts.length, 1);
  });

  await t.test("invalid PKCE and a rejected code exchange issue no session", async () => {
    pilot.issuer.setBrokenPkce(true);
    const broken = await pilot.roundTrip();
    expectRejected(await pilot.finish(broken.callback, broken.transaction), 401);
    assert.equal(pilot.issuer.tokenAttempts.at(-1)?.validPkce, false);
    pilot.issuer.setBrokenPkce(false);
    pilot.issuer.setMode("refuse");
    const refused = await pilot.roundTrip();
    expectRejected(await pilot.finish(refused.callback, refused.transaction), 401);
    expectRejected(await pilot.finish(refused.callback, refused.transaction), 401);
    assert.equal(pilot.issuer.tokenAttempts.length, 3);
  });
  assert.equal((await pilot.send("/v1/operator/items")).status, 401);
  checkNoArtifacts(pilot);
});

test("OIDC-03 only accepts the enrolled operator, trusted issuer and ES256 signing key", async t => {
  const now = Math.floor(Date.now() / 1000) * 1000;
  const pilot = await oidcPilot({ clock: () => now });
  t.after(pilot.close);
  const claims: [string, JWTPayload][] = [
    ["wrong issuer", { iss: "https://untrusted.openpass.invalid" }],
    ["wrong audience", { aud: "another-client" }],
    ["multiple audiences", { aud: [pilot.issuer.clientId, "another-client"], azp: pilot.issuer.clientId }],
    ["wrong authorized party", { azp: "another-client" }],
    ["wrong nonce", { nonce: randomUUID() }],
    ["missing nonce", { nonce: undefined }],
    ["expired assertion", { iat: now / 1000 - 60, exp: now / 1000 - 1 }],
    ["future issuance", { iat: now / 1000 + 60 }],
    ["wrong tenant", { tenant_id: "other-tenant" }],
    ["wrong role", { role: "reader" }],
    ["unenrolled subject", { sub: "other-operator" }],
  ];
  for (const [name, overrides] of claims) {
    await t.test(name, async () => {
      pilot.issuer.setClaims(overrides);
      const flow = await pilot.roundTrip();
      expectRejected(await pilot.finish(flow.callback, flow.transaction), 401);
      assert.equal(pilot.issuer.tokenAttempts.at(-1)?.validPkce, true);
    });
  }
  pilot.issuer.setClaims({});
  const untrusted = await createIdentityFixture(() => now);
  const signatures: [string, (token: string) => Promise<string>][] = [
    ["unconfigured signing key", token => untrusted.signOperator(decodeJwt(token))],
    ["unapproved signing algorithm", signWithWrongAlgorithm],
  ];
  for (const [name, transform] of signatures) {
    await t.test(name, async () => {
      pilot.issuer.setTransform(transform);
      const flow = await pilot.roundTrip();
      expectRejected(await pilot.finish(flow.callback, flow.transaction), 401);
      assert.equal(pilot.issuer.tokenAttempts.at(-1)?.validPkce, true);
    });
  }
  assert.equal(pilot.issuer.tokenAttempts.length, claims.length + signatures.length);
  assert.equal((await pilot.send("/v1/operator/items")).status, 401);
  checkNoArtifacts(pilot);
});

test("OIDC-04 bounds and sanitizes provider failure and denies an expired operator session", async t => {
  let now = Math.floor(Date.now() / 1000) * 1000;
  const logs = ["log", "info", "warn", "error", "debug"].map(level =>
    t.mock.method(console, level as "log" | "info" | "warn" | "error" | "debug", () => {}));
  const pilot = await oidcPilot({ clock: () => now });
  t.after(pilot.close);

  await t.test("authorization denial and token endpoint failures remain bounded", async () => {
    pilot.issuer.setAuthorizationError(true);
    const denied = await pilot.roundTrip();
    expectRejected(await pilot.finish(denied.callback, denied.transaction), 401);
    assert.equal(pilot.issuer.tokenAttempts.length, 0);
    pilot.issuer.setAuthorizationError(false);
    for (const mode of ["failure", "redirect"] as const) {
      pilot.issuer.setMode(mode);
      const flow = await pilot.roundTrip();
      expectRejected(await pilot.finish(flow.callback, flow.transaction), 503);
      expectRejected(await pilot.finish(flow.callback, flow.transaction), 401);
    }
    assert.equal(pilot.issuer.redirectHits(), 0);
  });

  await t.test("unresponsive provider hits the exchange deadline and clears the transaction", async () => {
    pilot.issuer.setMode("timeout");
    const flow = await pilot.roundTrip();
    const start = performance.now();
    expectRejected(await pilot.finish(flow.callback, flow.transaction), 503);
    const elapsed = performance.now() - start;
    assert.ok(elapsed >= 4_000 && elapsed < 8_000, "The token exchange exceeded its deadline");
    expectRejected(await pilot.finish(flow.callback, flow.transaction), 401);
  });

  await t.test("a short issuer expiry wins over the fifteen-minute session cap", async () => {
    pilot.issuer.setMode("valid");
    pilot.issuer.setClaims({ exp: now / 1000 + 45 });
    const flow = await pilot.roundTrip();
    const accepted = await pilot.finish(flow.callback, flow.transaction);
    assert.equal(accepted.status, 303);
    const cookie = sessionCookie(accepted);
    assert.ok(cookie, "Successful login did not issue a session");
    assert.ok(cookie.includes("; Max-Age=45"), "Operator session outlived its assertion");
    const session = cookiePair(cookie);
    pilot.issuer.artifacts.add(session.split("=")[1]!);
    const send = () => pilot.send("/v1/operator/items", { headers: { Cookie: session } });
    assert.equal((await send()).status, 200);
    now += 45_001;
    expectRejected(await send(), 401);
  });

  const capturedLogs = logs.flatMap(logger => logger.mock.calls.flatMap(call => call.arguments.map(String)));
  checkNoArtifacts(pilot, capturedLogs);
  assert.equal(capturedLogs.length, 0, "The application exposed unsolicited OIDC diagnostics");
});
