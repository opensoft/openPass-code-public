import { closeSync, openSync, readSync } from "node:fs";
import { isAbsolute } from "node:path";

export const configurationLimit = 65_536;

export function configuredPath(value: unknown): string {
  if (typeof value !== "string" || value.length > 4096 || !isAbsolute(value)) {
    throw new TypeError("Protected file path must be absolute");
  }
  return value;
}

export function readBounded(path: string): Buffer {
  const fd = openSync(path, "r");
  const bytes = Buffer.alloc(configurationLimit + 1);
  try {
    let used = 0;
    while (used < bytes.length) {
      const n = readSync(fd, bytes, used, bytes.length - used, null);
      if (n === 0) return bytes.subarray(0, used);
      used += n;
    }
    throw new TypeError("Protected file exceeds limit");
  } finally {
    closeSync(fd);
  }
}

export function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("Invalid runtime configuration object");
  }
  return value as Record<string, unknown>;
}

export function exact(record: Record<string, unknown>, keys: readonly string[]) {
  if (Object.keys(record).length !== keys.length || keys.some(key => !Object.hasOwn(record, key))) {
    throw new TypeError("Unexpected runtime configuration fields");
  }
}

export function string(value: unknown): string {
  if (typeof value !== "string" || !value || value.length > 2048) {
    throw new TypeError("Invalid runtime configuration string");
  }
  return value;
}
