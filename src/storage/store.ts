import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { STATUS_OPERATION } from "../connector/status.ts";
import { appendAudit } from "./audit.ts";

const migration = readFileSync(new URL("./migrations/001-pilot.sql", import.meta.url), "utf8");

export type Store = DatabaseSync;

export function transaction<T>(db: Store, operation: () => T): T {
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

export function openStore(path: string, clock: () => number = Date.now, destination?: string, operation: string = STATUS_OPERATION): Store {
  const db = new DatabaseSync(path, { timeout: 5000 });
  try {
    db.exec("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL");
    transaction(db, () => {
      db.exec(migration);
      if (destination !== undefined) {
        const columns = db.prepare("PRAGMA table_info(connector_binding)").all();
        if (!columns.some(column => column.name === "operation")) {
          db.exec("ALTER TABLE connector_binding ADD COLUMN operation TEXT NOT NULL DEFAULT 'service-status'");
        }
        db.prepare("INSERT OR IGNORE INTO connector_binding(singleton,destination,operation) VALUES(1,?,?)")
          .run(destination, operation);
        const binding = db.prepare("SELECT destination, operation FROM connector_binding WHERE singleton=1").get();
        if (binding?.destination !== destination) throw new Error("Connector binding differs from the stored destination");
        if (binding.operation !== operation) throw new Error("Connector binding differs from the stored operation");
      }
      const staged = db.prepare(`UPDATE versions SET state='write_unconfirmed' WHERE state='staged'
        RETURNING tenant,item_id,id,backend_version,
          (SELECT version FROM items WHERE tenant=versions.tenant AND id=versions.item_id) AS active_version`).all();
      for (const version of staged) {
        appendAudit(db, {
          tenant: String(version.tenant), actor: "system", itemId: String(version.item_id),
          versionId: String(version.id), action: version.active_version ? "rotate" : "enroll", outcome: "unknown",
          detail: version.backend_version ? "activation_interrupted" : "write_unconfirmed", clock,
        });
      }
      const pending = db.prepare(`UPDATE uses SET state = 'unknown' WHERE state = 'admitted'
        RETURNING tenant,request_id,item_id,grant_id,version,actor`).all();
      for (const use of pending) {
        appendAudit(db, {
          tenant: String(use.tenant), actor: String(use.actor), requestId: String(use.request_id),
          itemId: String(use.item_id), grantId: String(use.grant_id), versionId: String(use.version),
          action: "use", outcome: "unknown", detail: "interrupted", clock,
        });
      }
    });
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}
