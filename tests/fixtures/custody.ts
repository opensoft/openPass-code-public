import { randomUUID } from "node:crypto";

type ReadAttempt = { secretName: string; version: string };
type WriteAttempt = { secretName: string };
type Version = { value: string; enabled: boolean };

export class SyntheticCustodyError extends Error {
  readonly code: "unavailable" | "missing" | "disabled";

  constructor(code: SyntheticCustodyError["code"]) {
    super(code);
    this.code = code;
    this.name = "SyntheticCustodyError";
  }
}

export function createCustodyFixture(hooks: {
  beforeRead?: (attempt: ReadAttempt) => Promise<void>;
  beforeWrite?: (attempt: WriteAttempt) => Promise<void>;
} = {}) {
  const entries = new Map<string, Map<string, Version>>();
  const readAttempts: ReadAttempt[] = [];
  const writeAttempts: WriteAttempt[] = [];
  let readUnavailable = false;
  let writeUnavailable = false;

  return {
    reader: {
      async read(secretName: string, version: string): Promise<string> {
        const attempt = { secretName, version };
        readAttempts.push(attempt);
        await hooks.beforeRead?.(attempt);
        if (readUnavailable) throw new SyntheticCustodyError("unavailable");
        const entry = entries.get(secretName)?.get(version);
        if (!entry) throw new SyntheticCustodyError("missing");
        if (!entry.enabled) throw new SyntheticCustodyError("disabled");
        return entry.value;
      },
    },
    writer: {
      async write(secretName: string, value: string): Promise<string> {
        const attempt = { secretName };
        writeAttempts.push(attempt);
        await hooks.beforeWrite?.(attempt);
        if (writeUnavailable) throw new SyntheticCustodyError("unavailable");
        const version = randomUUID();
        let versions = entries.get(secretName);
        if (!versions) {
          versions = new Map();
          entries.set(secretName, versions);
        }
        versions.set(version, { value, enabled: true });
        return version;
      },
    },
    readAttempts: readAttempts as readonly ReadAttempt[],
    writeAttempts: writeAttempts as readonly WriteAttempt[],
    setReadUnavailable(unavailable: boolean) {
      readUnavailable = unavailable;
    },
    setWriteUnavailable(unavailable: boolean) {
      writeUnavailable = unavailable;
    },
    setVersionEnabled(secretName: string, version: string, enabled: boolean) {
      const entry = entries.get(secretName)?.get(version);
      if (!entry) throw new SyntheticCustodyError("missing");
      entry.enabled = enabled;
    },
  };
}
