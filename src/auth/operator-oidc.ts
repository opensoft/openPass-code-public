import { createHash, randomBytes } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { baseHeaders } from "../api/http.ts";
import { Problem } from "../api/problems.ts";

export interface OperatorOidcConfig {
  issuer: string;
  clientId: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  operatorOrigin: string;
}

export interface OperatorOidcOptions {
  clock?: () => number;
  fetch?: typeof globalThis.fetch;
}

type OpenSession = (assertion: string, nonce: string) => Promise<{ setCookie: string }>;

interface Transaction {
  state: string;
  verifier: string;
  nonce: string;
  expiresAt: number;
}

const ttl = 300_000;
const maxResponseBytes = 32_768;
const cookieName = "__Host-openpass-oidc";
const cookieAttributes = "Path=/; Secure; HttpOnly; SameSite=Lax";
const clearCookie = `${cookieName}=; ${cookieAttributes}; Max-Age=0`;

function httpsUrl(raw: string): URL {
  try {
    const url = new URL(raw);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash
      || url.href.includes("?") || url.href.includes("#") || url.href !== raw && url.origin !== raw) {
      throw new Problem(503);
    }
    return url;
  } catch {
    throw new Problem(503);
  }
}

function randomValue(): string {
  return randomBytes(32).toString("base64url");
}

function correlation(request: IncomingMessage): string | undefined {
  const prefix = cookieName + "=";
  const cookies = request.headers.cookie?.split(";").map(value => value.trim())
    .filter(value => value.startsWith(prefix));
  const value = cookies?.[0]?.slice(prefix.length);
  return cookies?.length === 1 && value && /^[A-Za-z0-9_-]{43}$/.test(value) ? value : undefined;
}

async function readAssertion(response: Response): Promise<string> {
  if (response.status === 400 || response.status === 401 || response.status === 403) throw new Problem(401);
  if (response.status !== 200 || !response.body ||
    response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
    throw new Problem(503);
  }
  const length = response.headers.get("content-length");
  if (length !== null && (!/^\d+$/.test(length) || Number(length) > maxResponseBytes)) throw new Problem(503);
  const reader = response.body.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxResponseBytes) throw new Problem(503);
      if (value.byteLength) parts.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const data: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(parts, size)));
  if (!data || typeof data !== "object" || !Object.hasOwn(data, "id_token")) throw new Problem(503);
  const assertion = (data as Record<string, unknown>).id_token;
  if (typeof assertion !== "string" || !assertion.length || assertion.length > 16_384) throw new Problem(503);
  return assertion;
}

export function createOperatorOidc(config: OperatorOidcConfig, openOperatorSession: OpenSession,
  options: OperatorOidcOptions = {}) {
  const { issuer, clientId, operatorOrigin } = config;
  const issuerOrigin = httpsUrl(issuer).origin;
  const authorizationEndpoint = httpsUrl(config.authorizationEndpoint);
  const tokenEndpoint = httpsUrl(config.tokenEndpoint);
  if (httpsUrl(operatorOrigin).origin !== operatorOrigin || authorizationEndpoint.origin !== issuerOrigin
    || tokenEndpoint.origin !== issuerOrigin || typeof clientId !== "string" || !clientId.trim()
    || clientId.length > 256) throw new Problem(503);
  const redirectUri = operatorOrigin + "/auth/callback";
  const transactions = new Map<string, Transaction>();
  const clock = options.clock ?? Date.now;
  const fetchToken = options.fetch ?? globalThis.fetch;

  async function exchange(code: string, verifier: string): Promise<string> {
    const controller = new AbortController();
    const deadline = Promise.withResolvers<never>();
    const timer = setTimeout(() => {
      deadline.reject(new Problem(503));
      controller.abort();
    }, 5_000);
    try {
      const request = fetchToken(tokenEndpoint.href, {
        method: "POST", redirect: "error", credentials: "omit", cache: "no-store", signal: controller.signal,
        headers: { Accept: "application/json", "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "authorization_code", client_id: clientId, code,
          redirect_uri: redirectUri, code_verifier: verifier }),
      }).then(readAssertion);
      return await Promise.race([request, deadline.promise]);
    } catch (error) {
      throw error instanceof Problem ? error : new Problem(503);
    } finally {
      clearTimeout(timer);
      controller.abort();
    }
  }

  return {
    clear(): void { transactions.clear(); },

    start(request: IncomingMessage, response: ServerResponse): void {
      baseHeaders(response);
      if (request.method !== "GET") throw new Problem(400);
      const now = clock();
      for (const [key, tx] of transactions) if (tx.expiresAt <= now) transactions.delete(key);
      const previous = correlation(request);
      if (previous) transactions.delete(previous);
      if (transactions.size >= 128) throw new Problem(503);
      const browser = randomValue();
      const tx = { state: randomValue(), verifier: randomValue(), nonce: randomValue(), expiresAt: now + ttl };
      transactions.set(browser, tx);
      const url = new URL(authorizationEndpoint);
      url.search = new URLSearchParams({ response_type: "code", scope: "openid", client_id: clientId,
        redirect_uri: redirectUri, state: tx.state, nonce: tx.nonce, code_challenge_method: "S256",
        code_challenge: createHash("sha256").update(tx.verifier).digest("base64url") }).toString();
      response.writeHead(303, { Location: url.href,
        "Set-Cookie": `${cookieName}=${browser}; ${cookieAttributes}; Max-Age=${ttl / 1000}` });
      response.end();
    },

    async finish(request: IncomingMessage, response: ServerResponse, params: URLSearchParams): Promise<void> {
      baseHeaders(response);
      if (request.method !== "GET") throw new Problem(400);
      const browser = correlation(request);
      const tx = browser && transactions.get(browser);
      const states = params.getAll("state");
      if (!browser || !tx || states.length !== 1 || states[0] !== tx.state) throw new Problem(401);
      // Consume synchronously before contacting the issuer, including provider errors and expired transactions.
      transactions.delete(browser);
      response.setHeader("Set-Cookie", clearCookie);
      const issuers = params.getAll("iss");
      const codes = params.getAll("code");
      const code = codes[0];
      if (tx.expiresAt <= clock() || issuers.length > 1 || issuers.length === 1 && issuers[0] !== issuer
        || params.has("error") || params.has("id_token") || params.has("access_token")
        || codes.length !== 1 || !code || code.length > 4096) throw new Problem(401);
      const assertion = await exchange(code, tx.verifier);
      if (tx.expiresAt <= clock()) throw new Problem(401);
      let session;
      try {
        session = await openOperatorSession(assertion, tx.nonce);
      } catch (error) {
        throw error instanceof Problem ? error : new Problem(401);
      }
      response.writeHead(303, { Location: "/auth/complete", "Set-Cookie": [clearCookie, session.setCookie] });
      response.end();
    },
  };
}
