import type { IncomingMessage, ServerResponse } from "node:http";
import { Problem, problemCodes } from "./problems.ts";

export const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export const ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9:_-]{0,127}$/;

export function identifier(value: unknown): string {
  if (typeof value !== "string" || !ID_PATTERN.test(value)) throw new Problem(400);
  return value;
}

export async function readObject(
  request: IncomingMessage, keys: readonly string[], maxBytes = 16384,
): Promise<Record<string, unknown>> {
  if (request.headers["content-type"]?.split(";")[0]?.trim() !== "application/json") {
    throw new Problem(400);
  }
  const size = request.headers["content-length"];
  if (size && (!/^\d+$/.test(size) || Number(size) > maxBytes)) throw new Problem(400);
  const parts: Buffer[] = [];
  let length = 0;
  for await (const part of request.iterator({ destroyOnReturn: false })) {
    if (!Buffer.isBuffer(part)) throw new Problem(400);
    length += part.length;
    if (length > maxBytes) {
      request.pause();
      throw new Problem(400);
    }
    parts.push(part);
  }
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(parts, length)));
  } catch {
    throw new Problem(400);
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Problem(400);
  const object = value as Record<string, unknown>;
  if (Object.keys(object).length !== keys.length || keys.some(key => !Object.hasOwn(object, key))) {
    throw new Problem(400);
  }
  return object;
}

export function baseHeaders(response: ServerResponse): void {
  response.setHeader("Cache-Control", "no-store");
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("Referrer-Policy", "no-referrer");
  response.setHeader("Content-Security-Policy",
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
}

export function sendJson(response: ServerResponse, status: number, value: unknown): void {
  baseHeaders(response);
  response.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  response.end(JSON.stringify(value));
}

export function sendProblem(response: ServerResponse, error: unknown, requestId: string): void {
  const status = error instanceof Problem ? error.status : 503;
  if (status === 400) response.setHeader("Connection", "close");
  sendJson(response, status, { code: problemCodes[status], request_id: requestId });
}
