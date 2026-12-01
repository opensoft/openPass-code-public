import { request } from "node:https";
import { isIP } from "node:net";
import { Problem } from "../api/problems.ts";

export const STATUS_OPERATION = "service-status";
export const STATUS_PATH = "/v1/status";
export type Status = "ready" | "degraded";

export interface StatusConnector {
  readonly destination: string;
  readonly operation?: string;
  read(secret: string): Promise<Status>;
}

export function createStatusConnector(
  origin: string, { ca, timeoutMs = 2000 }: { ca?: Buffer; timeoutMs?: number } = {},
): StatusConnector {
  const url = new URL(origin);
  if (url.protocol !== "https:" || origin !== url.origin || !Number.isInteger(timeoutMs)
    || timeoutMs < 1 || timeoutMs > 10000) throw new Error("Invalid status connector configuration");
  const destination = new URL(STATUS_PATH, url);
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (ca && !(isIP(host) && (host === "127.0.0.1" || host === "::1"))) {
    throw new Error("Fixture CA is limited to loopback");
  }
  return {
    destination: destination.href,
    async read(secret) {
      if (!/^[A-Za-z0-9._~+/=-]{1,4096}$/.test(secret)) throw new Problem(502);
      return new Promise<Status>((resolve, reject) => {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), timeoutMs);
        const fail = () => {
          clearTimeout(timer);
          reject(new Problem(502));
        };
        try {
          const outgoing = request(destination, {
            method: "GET",
            agent: false,
            ca,
            signal: controller.signal,
            headers: { Authorization: `Bearer ${secret}`, Accept: "application/json" },
          }, (incoming) => {
            incoming.on("error", fail);
            if (incoming.statusCode !== 200
              || incoming.headers["content-type"]?.split(";")[0]?.trim() !== "application/json") {
              incoming.destroy();
              fail();
              return;
            }
            const chunks: Buffer[] = [];
            let size = 0;
            incoming.on("data", (chunk: Buffer) => {
              size += chunk.length;
              if (size > 512) {
                incoming.destroy();
                fail();
              } else chunks.push(chunk);
            });
            incoming.once("end", () => {
              try {
                const result = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)));
                if (result === null || typeof result !== "object" || Array.isArray(result)
                  || Object.keys(result).length !== 1 || !Object.hasOwn(result, "status")
                  || result.status === secret || (result.status !== "ready" && result.status !== "degraded")) {
                  fail();
                  return;
                }
                clearTimeout(timer);
                resolve(result.status);
              } catch {
                fail();
              }
            });
          });
          outgoing.on("error", fail);
          outgoing.end();
        } catch {
          fail();
        }
      });
    },
  };
}
