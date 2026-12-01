import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer, request as httpsRequest } from "node:https";
import type { Server, ServerOptions } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { decodeJwt, SignJWT } from "jose";
import type { JWTPayload } from "jose";
import type { createIdentityFixture } from "./identity.ts";

const brokerHost = "127.0.0.1";
const issuerHost = "127.0.0.2";
const authorizePath = "/authorize";
const tokenPath = "/token";
type TokenMode = "valid" | "refuse" | "failure" | "timeout" | "redirect";

export async function createOidcTls() {
  const directory = await mkdtemp(join(tmpdir(), "openpass-oidc-tls-"));
  try {
    const keyPath = join(directory, "key.pem");
    const certPath = join(directory, "cert.pem");
    await promisify(execFile)("openssl", [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
      "-days", "1", "-subj", `/CN=${brokerHost}`,
      "-addext", `subjectAltName=IP:${brokerHost},IP:${issuerHost}`,
      "-addext", "extendedKeyUsage=serverAuth", "-keyout", keyPath, "-out", certPath,
    ], { timeout: 10_000 });
    const [key, cert] = await Promise.all([readFile(keyPath), readFile(certPath)]);
    return { key, cert };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

export async function closeHttpsServer(server: Server) {
  await new Promise<void>(resolve => {
    server.close(() => resolve());
    server.closeAllConnections();
  });
}

export function trustedLoopbackFetch(cert: Buffer, origins: readonly string[]): typeof fetch {
  return async (input, options) => {
    const target = new URL(input instanceof Request ? input.url : input);
    if (target.protocol !== "https:" || !origins.includes(target.origin)) {
      throw new Error("The synthetic HTTPS transport only permits its configured local origins");
    }
    const body = options?.body;
    if (body != null && typeof body !== "string" && !(body instanceof URLSearchParams)) {
      throw new Error("The synthetic HTTPS transport supports form bodies only");
    }
    const headers = new Headers(options?.headers);
    if (body instanceof URLSearchParams && !headers.has("content-type")) {
      headers.set("content-type", "application/x-www-form-urlencoded;charset=UTF-8");
    }
    return new Promise<Response>((resolve, reject) => {
      const request = httpsRequest(target, {
        ca: cert, agent: false, method: options?.method, signal: options?.signal ?? undefined,
        headers: Object.fromEntries(headers),
      }, incoming => {
        const status = incoming.statusCode ?? 500;
        if (status >= 300 && status < 400 && options?.redirect === "error") {
          incoming.resume();
          reject(new Error("The synthetic HTTPS transport refused a redirect"));
          return;
        }
        const responseHeaders = new Headers();
        for (let i = 0; i + 1 < incoming.rawHeaders.length; i += 2) {
          responseHeaders.append(incoming.rawHeaders[i]!, incoming.rawHeaders[i + 1]!);
        }
        const chunks: Buffer[] = [];
        incoming.on("data", (chunk: Buffer) => chunks.push(chunk));
        incoming.once("error", reject);
        incoming.once("end", () => resolve(new Response(
          status === 204 || status === 304 ? null : Buffer.concat(chunks).toString("utf-8"),
          { status, headers: responseHeaders },
        )));
      });
      request.once("error", reject);
      request.end(body?.toString());
    });
  };
}

function json(response: ServerResponse, status: number, payload: object) {
  response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  response.end(JSON.stringify(payload));
}

function queryParam(params: URLSearchParams, key: string) {
  const values = params.getAll(key);
  return values.length === 1 ? values[0] : undefined;
}

function redirect(response: ServerResponse, target: URL) {
  response.writeHead(302, { Location: target.href, "Cache-Control": "no-store" }).end();
}

async function readTokenForm(request: IncomingMessage) {
  if (request.headers["content-type"]?.split(";")[0] !== "application/x-www-form-urlencoded") {
    return null;
  }
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of request) {
    if (!Buffer.isBuffer(chunk)) return null;
    length += chunk.length;
    if (length > 8192) return null;
    chunks.push(chunk);
  }
  return new URLSearchParams(Buffer.concat(chunks).toString("utf-8"));
}

export async function startOidcIssuer(
  tls: ServerOptions,
  redirectUri: string,
  identities: Awaited<ReturnType<typeof createIdentityFixture>>,
) {
  const clientId = identities.ids.operatorAudience;
  const pendingCodes = new Map<string, { nonce: string; challenge: string }>();
  const tokenAttempts: { validPkce: boolean }[] = [];
  const artifacts = new Set<string>();
  const providerDetail = `synthetic-provider-detail-${randomUUID()}`;
  let issuer = "";
  let mode: TokenMode = "valid";
  let claims: JWTPayload = {};
  let transformToken: ((token: string) => Promise<string>) | undefined;
  let redirectHits = 0;
  let rejectAuthorization = false;
  let breakPkce = false;
  let interactiveAuthorization = false;

  function handleAuthorize(url: URL, response: ServerResponse) {
    const params = url.searchParams;
    const state = queryParam(params, "state");
    const nonce = queryParam(params, "nonce");
    const challenge = queryParam(params, "code_challenge");
    if (queryParam(params, "client_id") !== clientId || queryParam(params, "redirect_uri") !== redirectUri
      || queryParam(params, "response_type") !== "code" || queryParam(params, "code_challenge_method") !== "S256"
      || !(queryParam(params, "scope") ?? "").split(" ").includes("openid")
      || !state || !nonce || !challenge || !/^[A-Za-z0-9_-]{43}$/.test(challenge)) {
      json(response, 400, { error: "invalid_request" });
      return;
    }
    const callback = new URL(redirectUri);
    callback.searchParams.set("state", state);
    artifacts.add(state);
    artifacts.add(nonce);
    if (rejectAuthorization) {
      callback.searchParams.set("error", "access_denied");
      callback.searchParams.set("error_description", providerDetail);
      redirect(response, callback);
      return;
    }
    const code = randomBytes(32).toString("base64url");
    pendingCodes.set(code, { nonce, challenge: breakPkce ? "A".repeat(43) : challenge });
    artifacts.add(code);
    callback.searchParams.set("code", code);
    if (!interactiveAuthorization) {
      redirect(response, callback);
      return;
    }
    const link = callback.href.replaceAll("&", "&amp;").replaceAll('"', "&quot;");
    response.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    });
    response.end(`<!doctype html><html lang="en"><title>Disposable issuer</title>
<h1>Disposable issuer</h1><a href="${link}">Continue as disposable operator</a></html>`);
  }

  async function handleToken(request: IncomingMessage, response: ServerResponse) {
    const form = await readTokenForm(request);
    const code = form?.get("code") ?? "";
    const verifier = form?.get("code_verifier") ?? "";
    if (verifier) artifacts.add(verifier);
    const authorization = pendingCodes.get(code);
    pendingCodes.delete(code);
    const validPkce = !!authorization && /^[A-Za-z0-9._~-]{43,128}$/.test(verifier)
      && createHash("sha256").update(verifier).digest("base64url") === authorization.challenge;
    tokenAttempts.push({ validPkce });
    if (!authorization || !validPkce || form?.get("grant_type") !== "authorization_code"
      || form.get("client_id") !== clientId || form.get("redirect_uri") !== redirectUri
      || form.has("client_secret") || request.headers.authorization) {
      json(response, 400, { error: "invalid_grant", error_description: providerDetail });
      return;
    }
    switch (mode) {
      case "timeout":
        return;
      case "redirect":
        redirect(response, new URL("/unexpected-token-redirect", issuer));
        return;
      case "refuse":
        json(response, 400, { error: "invalid_grant", error_description: providerDetail });
        return;
      case "failure":
        json(response, 503, { error: "temporarily_unavailable", error_description: providerDetail });
        return;
    }
    const signed = await identities.signOperator({ iss: issuer, nonce: authorization.nonce, ...claims });
    const idToken = await (transformToken ? transformToken(signed) : signed);
    const accessToken = "synthetic-access-" + randomUUID();
    const refreshToken = "synthetic-refresh-" + randomUUID();
    for (const value of [idToken, accessToken, refreshToken]) artifacts.add(value);
    json(response, 200, { id_token: idToken, token_type: "Bearer", access_token: accessToken,
      refresh_token: refreshToken, expires_in: 300 });
  }

  const server = createServer(tls, (request, response) => {
    const url = new URL(request.url ?? "/", issuer);
    if (request.method === "GET" && url.pathname === authorizePath) handleAuthorize(url, response);
    else if (request.method === "POST" && url.pathname === tokenPath) {
      void handleToken(request, response).catch(() => json(response, 500, { error: "server_error" }));
    } else {
      if (url.pathname === "/unexpected-token-redirect") redirectHits++;
      response.writeHead(404).end();
    }
  });
  server.listen(0, issuerHost);
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  issuer = `https://${issuerHost}:${address.port}`;
  artifacts.add(providerDetail);

  return {
    issuer,
    clientId,
    authorizationEndpoint: issuer + authorizePath,
    tokenEndpoint: issuer + tokenPath,
    tokenAttempts,
    artifacts,
    redirectHits: () => redirectHits,
    setMode(next: TokenMode) { mode = next; },
    setClaims(next: JWTPayload) { claims = next; },
    setTransform(next?: (token: string) => Promise<string>) { transformToken = next; },
    setAuthorizationError(next: boolean) { rejectAuthorization = next; },
    setBrokenPkce(next: boolean) { breakPkce = next; },
    setInteractiveAuthorization(next: boolean) { interactiveAuthorization = next; },
    close: () => closeHttpsServer(server),
  };
}

export function signWithWrongAlgorithm(token: string) {
  return new SignJWT(decodeJwt(token)).setProtectedHeader({ alg: "HS256", typ: "JWT" })
    .sign(randomBytes(32));
}
