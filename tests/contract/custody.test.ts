import assert from "node:assert/strict";
import test from "node:test";
import type { KeyVaultSecret } from "@azure/keyvault-secrets";
import { CustodyError } from "../../src/custody/index.ts";
import { createKeyVaultCustody } from "../../src/custody/key-vault.ts";

const config = {
  vaultUrl: "https://openpass-test.vault.azure.net",
  readerClientId: "11111111-1111-4111-8111-111111111111",
  writerClientId: "22222222-2222-4222-8222-222222222222",
};
const name = "status-token";
const version = "0123456789abcdef0123456789abcdef";
const otherVersion = "fedcba9876543210fedcba9876543210";
const result: KeyVaultSecret = {
  name, value: "synthetic-token",
  properties: { name, version, enabled: true, vaultUrl: config.vaultUrl },
};

function safeError(code: CustodyError["code"]) {
  return (error: unknown) => error instanceof CustodyError
    && error.code === code && error.message === code && error.cause === undefined;
}

test("reader pins the requested version and writer returns only the new version", async () => {
  const calls: string[] = [];
  const { reader, writer } = createKeyVaultCustody({ ...config, vaultUrl: config.vaultUrl + "/" }, {
    reader: { async getSecret(key, options) {
      calls.push("get");
      assert.equal(key, name);
      assert.equal(options?.version, version);
      assert.ok(options?.abortSignal);
      return result;
    } },
    writer: { async setSecret(key, value, options) {
      calls.push("set");
      assert.equal(key, name);
      assert.equal(value, "synthetic-replacement");
      assert.equal(options?.enabled, true);
      assert.ok(options?.abortSignal);
      return { ...result, properties: { ...result.properties, version: otherVersion } };
    } },
  });
  assert.deepEqual(Object.keys(reader), ["read"]);
  assert.deepEqual(Object.keys(writer), ["write"]);
  assert.equal(await reader.read(name, version), "synthetic-token");
  assert.equal(await writer.write(name, "synthetic-replacement"), otherVersion);
  assert.deepEqual(calls, ["get", "set"]);
});

test("invalid names and absent or malformed pins never reach the SDK", async () => {
  let calls = 0;
  const call = async () => { calls++; return result; };
  const { reader, writer } = createKeyVaultCustody(config, {
    reader: { getSecret: call }, writer: { setSecret: call },
  });
  for (const pin of ["", "latest", "../version", version + "?q=1"]) {
    await assert.rejects(reader.read(name, pin), safeError("missing"));
  }
  for (const key of ["", "../other", "x/y", "x".repeat(128)]) {
    await assert.rejects(reader.read(key, version), safeError("missing"));
    await assert.rejects(writer.write(key, "synthetic"), safeError("unavailable"));
  }
  await assert.rejects(writer.write(name, ""), safeError("unavailable"));
  assert.equal(calls, 0);
});

test("invalid response identity, enablement or version fails closed", async () => {
  for (const properties of [
    { version: undefined }, { version: "bad" }, { enabled: undefined }, { enabled: false },
    { name: "other" }, { vaultUrl: "https://other-vault.vault.azure.net" },
  ]) {
    const invalid = async () => ({ ...result, properties: { ...result.properties, ...properties } });
    const { reader, writer } = createKeyVaultCustody(config, {
      reader: { getSecret: invalid }, writer: { setSecret: invalid },
    });
    const expected = properties.enabled === false ? "disabled" : "unavailable";
    await assert.rejects(reader.read(name, version), safeError(expected));
    await assert.rejects(writer.write(name, "synthetic"), safeError(expected));
  }
  for (const response of [
    { ...result, properties: { ...result.properties, version: otherVersion } },
    { ...result, value: undefined }, { ...result, value: "" }, { ...result, name: "other" },
  ]) {
    const { reader } = createKeyVaultCustody(config, {
      reader: { async getSecret() { return response; } }, writer: { async setSecret() { return result; } },
    });
    await assert.rejects(reader.read(name, version), safeError("unavailable"));
  }
});

test("SDK failures are mapped without propagating request or response data", async () => {
  for (const statusCode of [404, 403, 429, 503]) {
    let calls = 0;
    const fail = async () => {
      calls++;
      throw Object.assign(new Error("synthetic-sensitive-response"), {
        statusCode, request: { body: "synthetic-sensitive-body" },
      });
    };
    const { reader, writer } = createKeyVaultCustody(config, {
      reader: { getSecret: fail }, writer: { setSecret: fail },
    });
    const expected = statusCode === 404 ? "missing" : "unavailable";
    await assert.rejects(reader.read(name, version), safeError(expected));
    await assert.rejects(writer.write(name, "synthetic"), safeError(expected));
    assert.equal(calls, 2);
  }
});

test("deadline bounds both calls even when the dependency ignores cancellation", async () => {
  const signals: { aborted: boolean }[] = [];
  const hung = () => new Promise<KeyVaultSecret>(() => {});
  const { reader, writer } = createKeyVaultCustody({ ...config, timeoutMs: 10 }, {
    reader: { getSecret(_name, options) {
      signals.push(options!.abortSignal!);
      return hung();
    } },
    writer: { setSecret(_name, _value, options) {
      signals.push(options!.abortSignal!);
      return hung();
    } },
  });
  await Promise.all([
    assert.rejects(reader.read(name, version), safeError("unavailable")),
    assert.rejects(writer.write(name, "synthetic"), safeError("unavailable")),
  ]);
  assert.deepEqual(signals.map(signal => signal.aborted), [true, true]);
});

test("configuration accepts only distinct identity IDs, a dedicated Azure vault origin and a bounded timeout", () => {
  const configs = [
    ...["http://test.vault.azure.net", "https://test.vault.azure.net.evil.example",
      "https://a--b.vault.azure.net", "https://ab.vault.azure.net", config.vaultUrl + ":444",
      config.vaultUrl + "/secrets", config.vaultUrl + "?x", config.vaultUrl + "#x",
      "https://u:p@test.vault.azure.net"].map(vaultUrl => ({ ...config, vaultUrl })),
    { ...config, readerClientId: config.writerClientId },
    { ...config, readerClientId: "" }, { ...config, writerClientId: "invalid" },
    { ...config, timeoutMs: 0 }, { ...config, timeoutMs: 30_001 }, { ...config, timeoutMs: NaN },
    { ...config, endpoint: "https://another.example" },
  ];
  const call = async () => result;
  const clients = { reader: { getSecret: call }, writer: { setSecret: call } };
  for (const invalid of configs) {
    assert.throws(() => createKeyVaultCustody(invalid, clients), /Invalid Key Vault/);
  }
});
