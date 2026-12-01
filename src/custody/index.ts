export interface SecretReader {
  read(name: string, version: string): Promise<string>;
}

export interface SecretWriter {
  write(name: string, value: string): Promise<string>;
}

export class CustodyError extends Error {
  readonly code: "unavailable" | "missing" | "disabled";

  constructor(code: CustodyError["code"]) {
    super(code);
    this.name = "CustodyError";
    this.code = code;
  }
}
