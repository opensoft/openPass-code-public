import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { createServer as createTlsServer } from "node:https";
import type { ServerOptions as TlsOptions } from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import { pathToFileURL } from "node:url";
import { executeAgentUse } from "./api/agent-uses.ts";
import { baseHeaders, sendJson, sendProblem } from "./api/http.ts";
import { listAudit } from "./api/operator-audit.ts";
import { assignGrant, enrollItem, getItem, listGrants, listItems } from "./api/operator-items.ts";
import type { OperatorServices } from "./api/operator-items.ts";
import { disableOperatorItem, revokeOperatorGrant, rotateItem } from "./api/operator-lifecycle.ts";
import { Problem } from "./api/problems.ts";
import { IdentityError } from "./auth/index.ts";
import type { IdentityVerifier } from "./auth/index.ts";
import { createOperatorOidc } from "./auth/operator-oidc.ts";
import type { OperatorOidcConfig } from "./auth/operator-oidc.ts";
import { STATUS_OPERATION } from "./connector/status.ts";
import type { StatusConnector } from "./connector/status.ts";
import type { SecretReader, SecretWriter } from "./custody/index.ts";
import type { Store } from "./storage/store.ts";
import { openStore } from "./storage/store.ts";
import { loadRuntimeOptions } from "./runtime.ts";
import { serveOperatorPage } from "./web/index.ts";

interface Session {
  subject: string;
  tenantId: string;
  expiresAt: number;
  csrf: string;
}

export interface OpenPassOptions {
  dbPath: string;
  operatorOrigin: string;
  clock?: () => number;
  tls?: TlsOptions;
  oidc?: Omit<OperatorOidcConfig, "operatorOrigin">;
  oidcFetch?: typeof globalThis.fetch;
  identity?: IdentityVerifier;
  identityForStore?: (db: Store) => IdentityVerifier;
  custody?: { reader: SecretReader; writer: SecretWriter };
  enrollmentSecretName?: string;
  connector?: StatusConnector;
  observeAgentUse?: (evidence: AgentUseEvidence) => void;
}

export interface AgentUseEvidence {
  request_id: string;
  custody_reads: number;
  connector_calls: number;
}

const cookieName = "__Host-openpass-session";

function validOrigin(raw: string): boolean {
  const url = new URL(raw);
  return raw === url.origin && (url.protocol === "https:" || url.protocol === "http:"
    && (url.hostname === "127.0.0.1" || url.hostname === "[::1]"));
}

export function createOpenPass(options: OpenPassOptions) {
  if (!validOrigin(options.operatorOrigin)) throw new Error("Invalid operator origin");
  const clock = options.clock ?? Date.now;
  const sessions = new Map<string, Session>();
  const { custody, connector } = options;
  const operation = connector?.operation ?? STATUS_OPERATION;
  const publicUrl = new URL(options.operatorOrigin);
  if (options.oidc && (!(options.identity || options.identityForStore) || !options.tls || publicUrl.protocol !== "https:")) {
    throw new TypeError("Operator OIDC requires configured identity and HTTPS");
  }

  const db = openStore(options.dbPath, clock, connector?.destination, operation);
  let identity: IdentityVerifier | undefined;
  try {
    identity = options.identityForStore ? options.identityForStore(db) : options.identity;
    if (identity && connector && identity.operation !== operation) throw new Error("Identity and connector operations differ");
  } catch (error) {
    db.close();
    throw error;
  }

  async function openOperatorSession(assertion: string, expectedNonce: string) {
    if (!identity || !expectedNonce) throw new Problem(503);
    let actor;
    try {
      actor = await identity.verifyOperator(assertion, expectedNonce);
    } catch (error) {
      if (error instanceof IdentityError && options.oidc) throw new Problem(401);
      throw error;
    }
    const now = clock();
    if (actor.expiresAt <= now) throw new Problem(401);
    for (const [key, session] of sessions) if (session.expiresAt <= now) sessions.delete(key);
    if (sessions.size >= 128) throw new Problem(503);
    const token = randomBytes(32).toString("base64url");
    const csrfToken = randomBytes(32).toString("base64url");
    sessions.set(token, { ...actor, csrf: csrfToken, expiresAt: Math.min(actor.expiresAt, now + 900000) });
    const cookie = `${cookieName}=${token}`;
    return { cookie, csrfToken, setCookie: `${cookie}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.max(0, Math.floor((Math.min(actor.expiresAt, now + 900000) - now) / 1000))}` };
  }

  function currentSession(request: IncomingMessage): Session {
    const candidates = request.headers.cookie?.split(";").map(x => x.trim())
      .filter(x => x.startsWith(`${cookieName}=`)) ?? [];
    const token = candidates[0]?.slice(cookieName.length + 1) ?? "";
    const session = candidates.length === 1 ? sessions.get(token) : undefined;
    if (!session || session.expiresAt <= clock()) {
      if (session) sessions.delete(token);
      throw new Problem(401);
    }
    if (request.method !== "GET") {
      const proof = request.headers["x-csrf-token"];
      if (request.headers.origin !== options.operatorOrigin || typeof proof !== "string"
        || !/^[a-zA-Z0-9_-]{43}$/.test(proof)
        || !timingSafeEqual(Buffer.from(proof), Buffer.from(session.csrf))) throw new Problem(403);
    }
    return session;
  }

  const oidc = options.oidc && createOperatorOidc(
    { ...options.oidc, operatorOrigin: options.operatorOrigin }, openOperatorSession,
    { clock, fetch: options.oidcFetch },
  );

  async function handle(request: IncomingMessage, response: ServerResponse) {
    let id: string = randomUUID();
    try {
      const target = request.url ?? "";
      if (!target.startsWith("/") || target.startsWith("//")) throw new Problem(400);
      const path = target.split("?", 1)[0] ?? "";
      const params = new URLSearchParams(target.slice(path.length + 1));
      const method = request.method;
      if (oidc && request.headers.host !== publicUrl.host) throw new Problem(400);
      if (oidc && method === "GET" && path === "/auth/login") {
        oidc.start(request, response);
        return;
      }
      if (oidc && method === "GET" && path === "/auth/callback") {
        await oidc.finish(request, response, params);
        return;
      }
      // A browser arriving from an issuer document can withhold the Strict
      // session cookie during the redirect chain. Navigate from this document.
      if (oidc && method === "GET" && path === "/auth/complete") {
        baseHeaders(response);
        response.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        response.end('<!doctype html><html lang="en"><meta charset="utf-8"><title>Continue to openPass</title>'
          + '<meta http-equiv="refresh" content="0;url=/"><main><a href="/">Continue to the vault</a></main></html>');
        return;
      }
      if (method === "GET" && path === "/healthz") {
        sendJson(response, 200, { status: "ready" });
        return;
      }
      if (method === "GET" && (path === "/assets/operator.js" || path === "/assets/operator.css")
        && serveOperatorPage(request, response, "")) return;
      if (method === "POST" && path === "/v1/agent/uses") {
        if (!identity || !custody || !connector) throw new Problem(503);
        const observe = options.observeAgentUse;
        let requestId: string | undefined;
        let custodyReads = 0;
        let connectorCalls = 0;
        try {
          const reader = observe ? {
            read: (name: string, version: string) => {
              custodyReads += 1;
              return custody.reader.read(name, version);
            },
          } : custody.reader;
          const useConnector = observe ? {
            destination: connector.destination,
            operation: connector.operation,
            read: (secret: string) => {
              connectorCalls += 1;
              return connector.read(secret);
            },
          } : connector;
          const result = await executeAgentUse({ db, identity, reader, connector: useConnector, clock }, request, newId => {
            id = requestId = newId;
          });
          sendJson(response, 200, result);
        } finally {
          if (observe && requestId) {
            observe({ request_id: requestId, custody_reads: custodyReads, connector_calls: connectorCalls });
          }
        }
        return;
      }
      const session = currentSession(request);
      if (method === "GET" && path === "/" && serveOperatorPage(request, response, session.csrf)) return;
      if (!identity || !custody || !connector) throw new Problem(503);
      const services: OperatorServices = { db, identity, ...custody, connector, enrollmentSecretName: options.enrollmentSecretName };
      const actor = { tenant: session.tenantId, actor: session.subject, clock, operation };
      if (method === "GET") {
        const selectedItemId = /^\/operator\/items\/([A-Za-z0-9:_-]{1,128})$/.exec(path)?.[1];
        if (selectedItemId) {
          sendJson(response, 200, getItem(db, actor, selectedItemId));
          return;
        }
      }
      const resource = /^\/v1\/operator\/items\/([A-Za-z0-9:_-]{1,128})\/(grants|disable|rotations)(?:\/([A-Za-z0-9:_-]{1,128})\/revoke)?$/.exec(path);
      const [, itemId, subresource, grantId] = resource ?? [];
      let result: unknown;
      let status = 200;
      if (method === "GET" && path === "/v1/operator/items") result = listItems(db, actor, params);
      else if (method === "GET" && path === "/v1/operator/audit") result = listAudit(db, actor, params);
      else if (method === "POST" && path === "/v1/operator/items") {
        result = await enrollItem(services, actor, request);
        status = 201;
      } else if (method === "GET" && itemId && subresource === "grants" && !grantId) {
        result = listGrants(db, actor, itemId, params);
      } else if (method === "POST" && itemId && subresource === "grants") {
        if (grantId) result = revokeOperatorGrant(services, actor, itemId, grantId);
        else {
          result = await assignGrant(services, actor, itemId, request);
          status = 201;
        }
      } else if (method === "POST" && itemId && !grantId && subresource === "rotations") {
        result = await rotateItem(services, actor, itemId, request);
      } else if (method === "POST" && itemId && !grantId && subresource === "disable") {
        result = disableOperatorItem(services, actor, itemId);
      } else throw new Problem(400);
      sendJson(response, status, result);
    } catch (error) {
      if (response.writableEnded || response.destroyed) return;
      if (oidc && error instanceof Problem && error.status === 401
        && request.method === "GET" && request.url === "/") {
        baseHeaders(response);
        response.writeHead(401, { "Content-Type": "text/html; charset=utf-8" });
        response.end('<!doctype html><html lang="en"><meta charset="utf-8"><title>openPass sign in</title>'
          + '<main><h1>openPass</h1><a href="/auth/login">Sign in to the vault</a></main></html>');
      } else sendProblem(response, error, id);
    }
  }

  const limits = { requestTimeout: 15000, headersTimeout: 5000, maxHeaderSize: 24576 };
  const server = options.tls ? createTlsServer({ ...options.tls, ...limits }, handle) : createServer(limits, handle);
  server.once("close", () => {
    sessions.clear();
    oidc?.clear();
    db.close();
  });
  return { server, openOperatorSession };
}

const invoked = process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;
if (invoked) {
  const host = process.env.OPENPASS_HOST ?? "127.0.0.1";
  const port = Number(process.env.OPENPASS_PORT ?? 8047);
  const dbPath = process.env.OPENPASS_DB_PATH;
  if (host !== "127.0.0.1" || !dbPath || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("Explicit loopback port and local metadata path required");
  }
  const configPath = process.env.OPENPASS_CONFIG_FILE;
  const options = configPath ? loadRuntimeOptions(configPath, dbPath)
    : { dbPath, operatorOrigin: `http://${host}:${port}` };
  const { server } = createOpenPass(options);
  server.listen(port, host);
}
