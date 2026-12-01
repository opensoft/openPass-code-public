import { DatabaseSync } from "node:sqlite";
import { Problem } from "../api/problems.ts";

export interface Actor {
  issuer: string;
  tenant: string;
  subject: string;
}

export interface Envelope {
  iv: string;
  data: string;
}

export interface VaultKey {
  salt: string;
  wrapped: Envelope;
}

export interface LoginEnvelope {
  summary: Envelope;
  secret: Envelope;
}

export interface Revision {
  version: number;
  envelope: LoginEnvelope | null;
}

export function openHumanVault(path: string) {
  const db = new DatabaseSync(path);
  try {
    db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA busy_timeout = 2500;
      CREATE TABLE IF NOT EXISTS vaults (
        issuer TEXT NOT NULL, tenant TEXT NOT NULL, subject TEXT NOT NULL, id TEXT NOT NULL UNIQUE,
        key TEXT NOT NULL, PRIMARY KEY (issuer, tenant, subject)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS revisions (
        vault TEXT NOT NULL REFERENCES vaults(id), item TEXT NOT NULL,
        version INTEGER NOT NULL, envelope TEXT, PRIMARY KEY (vault, item, version)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS vault_audit (
        request TEXT PRIMARY KEY, at TEXT NOT NULL, issuer TEXT NOT NULL, tenant TEXT NOT NULL,
        subject TEXT NOT NULL, item TEXT, action TEXT NOT NULL, status INTEGER NOT NULL
      ) STRICT;
    `);
  } catch (error) {
    db.close();
    throw error;
  }

  function ownedVault({ issuer, tenant, subject }: Actor) {
    return db.prepare("SELECT id, key FROM vaults WHERE issuer = ? AND tenant = ? AND subject = ?")
      .get(issuer, tenant, subject) as { id: string; key: string } | undefined;
  }

  function requireVault(actor: Actor, vault: string) {
    if (ownedVault(actor)?.id !== vault) throw new Problem(403);
  }

  function atomic<T>(operation: () => T): T {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = operation();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }

  function audit(actor: Actor, request: string, action: string, status: number, item: string | null) {
    db.prepare("INSERT INTO vault_audit VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(request, new Date().toISOString(), actor.issuer, actor.tenant, actor.subject, item, action, status);
  }

  function getVault(actor: Actor) {
    const row = ownedVault(actor);
    if (!row) return null;
    return { id: row.id, key: JSON.parse(row.key) as VaultKey };
  }

  function createVault(actor: Actor, id: string, key: VaultKey, request: string) {
    atomic(() => {
      const written = db.prepare("INSERT OR IGNORE INTO vaults VALUES (?, ?, ?, ?, ?)")
        .run(actor.issuer, actor.tenant, actor.subject, id, JSON.stringify(key));
      if (written.changes !== 1) throw new Problem(409);
      audit(actor, request, "create_vault", 201, null);
    });
  }

  function latest(actor: Actor, vault: string) {
    requireVault(actor, vault);
    const rows = db.prepare(`
      SELECT item, version, envelope FROM revisions
      WHERE vault = ? AND (item, version) IN (
        SELECT item, MAX(version) FROM revisions WHERE vault = ? GROUP BY item
      ) ORDER BY item
    `).all(vault, vault);
    return rows.map(row => ({
      id: String(row.item), version: Number(row.version),
      envelope: row.envelope === null ? null : JSON.parse(String(row.envelope)) as LoginEnvelope,
    }));
  }

  function history(actor: Actor, vault: string, item: string): Revision[] {
    requireVault(actor, vault);
    const rows = db.prepare(`
      SELECT version, envelope FROM revisions WHERE vault = ? AND item = ? ORDER BY version DESC
    `).all(vault, item);
    if (rows.length === 0) throw new Problem(403);
    return rows.map(row => ({
      version: Number(row.version),
      envelope: row.envelope === null ? null : JSON.parse(String(row.envelope)) as LoginEnvelope,
    }));
  }

  function put(actor: Actor, vault: string, item: string, expectedVersion: number,
    envelope: LoginEnvelope | null, request: string) {
    return atomic(() => {
      requireVault(actor, vault);
      const current = db.prepare(`
        SELECT version, envelope FROM revisions WHERE vault = ? AND item = ? ORDER BY version DESC LIMIT 1
      `).get(vault, item);
      const version = Number(current?.version ?? 0);
      if (version !== expectedVersion || version >= 100 || envelope === null && (!current || current.envelope === null)) {
        throw new Problem(409);
      }
      if (version === 0 && Number(db.prepare("SELECT COUNT(DISTINCT item) AS total FROM revisions WHERE vault = ?")
        .get(vault)?.total) >= 100) throw new Problem(409);
      db.prepare("INSERT INTO revisions VALUES (?, ?, ?, ?)")
        .run(vault, item, version + 1, envelope === null ? null : JSON.stringify(envelope));
      audit(actor, request, "write_version", 201, item);
      return version + 1;
    });
  }

  return { getVault, createVault, latest, history, put, audit, close: () => db.close() };
}
