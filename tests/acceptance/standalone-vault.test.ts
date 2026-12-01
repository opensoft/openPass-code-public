import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import type { webcrypto } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { createVaultServer } from "../../src/human-vault/server.ts";
import type { LoginEnvelope, Revision, VaultKey } from "../../src/human-vault/store.ts";
import { createIdentityFixture } from "../fixtures/identity.ts";
import { reservePort } from "../fixtures/oidc.ts";
import { closeHttpsServer, createOidcTls, startOidcIssuer, trustedLoopbackFetch } from "../fixtures/oidc-issuer.ts";

type LoginSummary = { title: string; username: string; website: string };
type Login = LoginSummary & { password: string };

const cryptoModule = new URL("../../src/human-vault/web/crypto.mjs", import.meta.url);
const { createKey, unlockKey, sealLogin, openSummary, openPassword } = await import(cryptoModule.href) as {
  createKey: (vault: string, passphrase: string) => Promise<VaultKey & { key: webcrypto.CryptoKey }>;
  unlockKey: (vault: string, wrapped: VaultKey, passphrase: string) => Promise<webcrypto.CryptoKey>;
  sealLogin: (key: webcrypto.CryptoKey, vault: string, item: string, version: number, login: Login) => Promise<LoginEnvelope>;
  openSummary: (key: webcrypto.CryptoKey, vault: string, item: string, revision: Revision) => Promise<LoginSummary>;
  openPassword: (key: webcrypto.CryptoKey, vault: string, item: string, revision: Revision) => Promise<string>;
};

test("standalone personal vault works over HTTPS with no wallet and protects versioned login data", async t => {
  const directory = await mkdtemp(join(tmpdir(), "openpass-human-"));
  let closeIssuer: (() => Promise<void>) | undefined;
  let closeVault: (() => Promise<void>) | undefined;
  t.after(async () => {
    try {
      await closeVault?.();
    } finally {
      try {
        await closeIssuer?.();
      } finally {
        await rm(directory, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
      }
    }
  });
  const path = join(directory, "vault.sqlite");
  const [port, tls, identities] = await Promise.all([reservePort(), createOidcTls(), createIdentityFixture()]);
  const origin = "https://127.0.0.1:" + port;
  const issuer = await startOidcIssuer(tls, origin + "/auth/callback", identities);
  closeIssuer = issuer.close;
  const owner = identities.ids.operatorSubject;
  const server = createVaultServer({
    dbPath: path, tls, origin, oidc: issuer, jwks: identities.operatorJwks,
    oidcFetch: trustedLoopbackFetch(tls.cert, [issuer.issuer]),
    accounts: [{ subject: owner, tenant: "tenant-a" }, { subject: "another-owner", tenant: "tenant-a" },
      { subject: "foreign-owner", tenant: "tenant-b" }],
  });
  server.listen(port, "127.0.0.1");
  await once(server, "listening");
  // Close the writer before removing its WAL and database files.
  closeVault = () => closeHttpsServer(server);
  const https = trustedLoopbackFetch(tls.cert, [origin, issuer.issuer]);
  function send(target: string | URL, options: RequestInit = {}) {
    return https(new URL(target, origin), { redirect: "manual", signal: AbortSignal.timeout(5000), ...options });
  }

  async function authenticate(sub: string) {
    issuer.setClaims({ sub });
    const begin = await send("/auth/login");
    assert.equal(begin.status, 303);
    const transaction = begin.headers.getSetCookie()[0]!.split(";", 1)[0]!;
    const provider = await send(begin.headers.get("Location")!);
    const finish = await send(provider.headers.get("Location")!, { headers: { Cookie: transaction } });
    assert.equal((await send(provider.headers.get("Location")!, { headers: { Cookie: transaction } })).status, 401);
    return finish;
  }

  async function signIn(sub: string) {
    const finish = await authenticate(sub);
    assert.equal(finish.status, 303);
    assert.equal(finish.headers.get("Location"), "/auth/complete");
    const cookie = finish.headers.getSetCookie().find(value => value.startsWith("__Host-openpass-vault="))!;
    assert.match(cookie, /Secure; HttpOnly; SameSite=Strict/);
    const credentials = cookie.split(";", 1)[0]!;
    const session = await send("/v1/session", { headers: { Cookie: credentials } });
    assert.equal(session.status, 200);
    const { csrf } = await session.json() as { csrf: string };
    return {
      get: (target: string) => send(target, { headers: { Cookie: credentials } }),
      write: (target: string, method: string, value?: object, requestOrigin = origin) =>
        send(target, { method, headers: {
          Cookie: credentials, "x-csrf-token": csrf, Origin: requestOrigin,
          ...(value && { "Content-Type": "application/json" }),
        }, body: value ? JSON.stringify(value) : undefined }),
    };
  }

  assert.equal((await send("/v1/vault")).status, 401);
  assert.equal((await authenticate("unenrolled-owner")).status, 401);
  const page = await send("/");
  assert.equal(page.headers.get("Cache-Control"), "no-store");
  assert.match(page.headers.get("Content-Security-Policy")!, /frame-ancestors 'none'/);
  assert.match(await page.text(), /src="\/assets\/vault.mjs"/);
  assert.equal((await send("/assets/crypto.mjs")).status, 200);

  const signedIn = await signIn(owner);
  assert.equal(await (await signedIn.get("/v1/vault")).json(), null);
  const vault = randomUUID();
  const item = randomUUID();
  const passphrase = "test-unlock-" + randomUUID();
  const { key, ...wrapped } = await createKey(vault, passphrase);
  const { title, username, website, password } = {
    title: "title-" + randomUUID(), username: "user-" + randomUUID(),
    website: "https://site-" + randomUUID() + ".invalid", password: "password-" + randomUUID(),
  };
  const login = { title, username, website, password };
  assert.equal(key.extractable, false);
  assert.equal((await signedIn.write("/v1/vault", "PUT", { id: vault, ...wrapped }, "https://wrong.invalid")).status, 403);
  assert.equal((await signedIn.write("/v1/vault", "PUT", { id: vault, ...wrapped })).status, 201);
  const { key: savedKey } = await (await signedIn.get("/v1/vault")).json() as { key: VaultKey };
  await assert.rejects(unlockKey(vault, savedKey, "wrong passphrase"));
  await assert.rejects(unlockKey(randomUUID(), savedKey, passphrase));
  const reopened = await unlockKey(vault, savedKey, passphrase);
  const itemPath = "/v1/vault/" + vault + "/items/" + item;
  const first = await sealLogin(key, vault, item, 1, login);
  assert.equal((await signedIn.write(itemPath, "PUT", {
    expectedVersion: 0, envelope: { ...first, plaintext: password },
  })).status, 400);
  assert.equal((await signedIn.write(itemPath, "PUT", { expectedVersion: 0, envelope: first })).status, 201);
  const secondLogin = { ...login, password: "replacement-" + randomUUID() };
  const second = await sealLogin(key, vault, item, 2, secondLogin);
  const writers = await Promise.all([
    signedIn.write(itemPath, "PUT", { expectedVersion: 1, envelope: second }),
    signedIn.write(itemPath, "PUT", { expectedVersion: 1, envelope: second }),
  ]);
  assert.deepEqual(writers.map(response => response.status).sort(), [201, 409]);
  assert.equal((await signedIn.write(itemPath, "PUT", { expectedVersion: 2, envelope: null })).status, 201);
  const history = await (await signedIn.get(itemPath)).json() as Revision[];
  assert.deepEqual(history.map(row => row.version), [3, 2, 1]);
  assert.equal(history[0]!.envelope, null);
  assert.equal(await openPassword(reopened, vault, item, history[1]!), secondLogin.password);
  await assert.rejects(openPassword(reopened, vault, item, { version: 1, envelope: second }));
  await assert.rejects(openSummary(reopened, vault, randomUUID(), history[2]!));
  await assert.rejects(openSummary(reopened, vault, item, { version: 1,
    envelope: { summary: first.secret, secret: first.summary } }));
  const prior = { ...await openSummary(reopened, vault, item, history[2]!),
    password: await openPassword(reopened, vault, item, history[2]!) };
  assert.deepEqual(prior, login);
  const fourth = await sealLogin(reopened, vault, item, 4, prior);
  assert.equal((await signedIn.write(itemPath, "PUT", { expectedVersion: 3, envelope: fourth })).status, 201);
  const restored = await (await signedIn.get("/v1/vault/" + vault + "/items")).json() as Array<Revision & { id: string }>;
  assert.equal(restored.length, 1);
  assert.equal(restored[0]!.id, item);
  assert.equal(restored[0]!.version, 4);
  assert.equal(await openPassword(reopened, vault, item, restored[0]!), password);

  for (const subject of ["another-owner", "foreign-owner"]) {
    const other = await signIn(subject);
    assert.equal(await (await other.get("/v1/vault")).json(), null);
    assert.equal((await other.get(itemPath)).status, 403);
    assert.equal((await other.get("/v1/vault/" + vault + "/items")).status, 403);
    assert.equal((await other.write(itemPath, "PUT", { expectedVersion: 4, envelope: first })).status, 403);
  }
  assert.ok(issuer.tokenAttempts.every(attempt => attempt.validPkce));
  assert.equal((await signedIn.write("/v1/sign-out", "POST")).status, 200);
  assert.equal((await signedIn.get("/v1/vault")).status, 401);

  const storage = new DatabaseSync(path, { readOnly: true });
  try {
    const audit = storage.prepare("SELECT tenant, subject, action, status FROM vault_audit").all();
    assert.equal(audit.filter(row => row.action === "read_history" && row.status === 403).length, 2);
    assert.equal(audit.filter(row => row.action === "write_version" && row.status === 201).length, 4);
    const rows = storage.prepare("SELECT * FROM revisions").all();
    assert.equal(rows.length, 4);
    for (const copy of [JSON.stringify(audit), JSON.stringify(rows), await readFile(path), await readFile(path + "-wal")]) {
      for (const secret of [passphrase, title, username, website, password, secondLogin.password]) {
        assert.equal(copy.includes(secret), false);
      }
    }
  } finally {
    storage.close();
  }
});
