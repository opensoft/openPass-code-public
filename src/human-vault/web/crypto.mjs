const text = new TextEncoder();
const decode = new TextDecoder("utf-8", { fatal: true });

function bytes(value) {
  return Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), character => character.codePointAt(0));
}

function encoded(value) {
  return btoa(String.fromCodePoint(...new Uint8Array(value))).split("=", 1)[0]
    .replaceAll("+", "-").replaceAll("/", "_");
}

function associatedData(...fields) {
  return text.encode(JSON.stringify(["openpass-human-vault-v1", ...fields]));
}

async function derive(passphrase, salt, usage) {
  const material = text.encode(passphrase);
  try {
    const base = await crypto.subtle.importKey("raw", material, "PBKDF2", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: 600_000 },
      base, { name: "AES-GCM", length: 256 }, false, [usage],
    );
  } finally {
    material.fill(0);
  }
}

function cipher(iv, bind) {
  return { name: "AES-GCM", iv, additionalData: bind };
}

export async function createKey(id, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const wrapKey = await derive(passphrase, salt, "wrapKey");
  const material = crypto.getRandomValues(new Uint8Array(32));
  try {
    const key = await crypto.subtle.importKey("raw", material, "AES-GCM", true, ["encrypt", "decrypt"]);
    const wrapped = await crypto.subtle.wrapKey("raw", key, wrapKey, cipher(iv, associatedData(id, "key")));
    return {
      key: await crypto.subtle.importKey("raw", material, "AES-GCM", false, ["encrypt", "decrypt"]),
      salt: encoded(salt), wrapped: { iv: encoded(iv), data: encoded(wrapped) },
    };
  } finally {
    material.fill(0);
  }
}

export async function unlockKey(id, { salt, wrapped }, passphrase) {
  const wrapKey = await derive(passphrase, bytes(salt), "unwrapKey");
  return crypto.subtle.unwrapKey("raw", bytes(wrapped.data), wrapKey,
    cipher(bytes(wrapped.iv), associatedData(id, "key")), "AES-GCM", false, ["encrypt", "decrypt"]);
}

async function seal(key, value, bind) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const raw = text.encode(JSON.stringify(value));
  try {
    return { iv: encoded(iv), data: encoded(await crypto.subtle.encrypt(cipher(iv, bind), key, raw)) };
  } finally {
    raw.fill(0);
  }
}

async function unseal(key, sealed, bind) {
  const raw = new Uint8Array(await crypto.subtle.decrypt(cipher(bytes(sealed.iv), bind), key, bytes(sealed.data)));
  try {
    return JSON.parse(decode.decode(raw));
  } finally {
    raw.fill(0);
  }
}

export async function sealLogin(key, vault, item, version, { title, username, website, password }) {
  const summary = await seal(key, { title, username, website }, associatedData(vault, item, version, "login-summary"));
  const secret = await seal(key, { password }, associatedData(vault, item, version, "login-secret"));
  return { summary, secret };
}

export function openSummary(key, vault, item, { version, envelope }) {
  return unseal(key, envelope.summary, associatedData(vault, item, version, "login-summary"));
}

export async function openPassword(key, vault, item, { version, envelope }) {
  const { password } = await unseal(key, envelope.secret, associatedData(vault, item, version, "login-secret"));
  return password;
}
