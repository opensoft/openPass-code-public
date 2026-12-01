PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS connector_binding (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1), destination TEXT NOT NULL,
  operation TEXT NOT NULL DEFAULT 'service-status'
) STRICT;
CREATE TABLE IF NOT EXISTS items (
  tenant TEXT NOT NULL, id TEXT NOT NULL, label TEXT NOT NULL, name TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL CHECK(state IN ('staged','active','disabled')),
  version TEXT, last_used_at TEXT,
  PRIMARY KEY (tenant,id),
  FOREIGN KEY (tenant,id,version) REFERENCES versions(tenant,item_id,id)
) STRICT;
CREATE TABLE IF NOT EXISTS versions (
  tenant TEXT NOT NULL, item_id TEXT NOT NULL, id TEXT NOT NULL,
  backend_version TEXT, state TEXT NOT NULL CHECK(state IN ('staged','write_unconfirmed','failed','active','retired')),
  PRIMARY KEY (tenant,item_id,id),
  FOREIGN KEY (tenant,item_id) REFERENCES items(tenant,id)
) STRICT;
CREATE TABLE IF NOT EXISTS grants (
  tenant TEXT NOT NULL, id TEXT NOT NULL, item_id TEXT NOT NULL,
  issuer_ref TEXT NOT NULL, holder TEXT NOT NULL, composition TEXT NOT NULL,
  expires_at TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('active','revoked')),
  PRIMARY KEY (tenant,id), UNIQUE (tenant,issuer_ref),
  FOREIGN KEY (tenant,item_id) REFERENCES items(tenant,id)
) STRICT;
CREATE TABLE IF NOT EXISTS uses (
  tenant TEXT NOT NULL, request_id TEXT NOT NULL, item_id TEXT NOT NULL, grant_id TEXT NOT NULL,
  version TEXT NOT NULL, actor TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('admitted','succeeded','failed','unknown')),
  PRIMARY KEY (tenant,request_id),
  FOREIGN KEY (tenant,item_id,version) REFERENCES versions(tenant,item_id,id),
  FOREIGN KEY (tenant,grant_id) REFERENCES grants(tenant,id)
) STRICT;
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, event_id TEXT NOT NULL UNIQUE,
  request_id TEXT, item_id TEXT, grant_id TEXT, version_id TEXT, actor TEXT NOT NULL,
  action TEXT NOT NULL CHECK(action IN ('enroll','assign','use','rotate','disable','revoke')),
  outcome TEXT NOT NULL CHECK(outcome IN ('denied','admitted','succeeded','failed','unknown')),
  detail TEXT NOT NULL, occurred_at TEXT NOT NULL
) STRICT;
CREATE INDEX IF NOT EXISTS audit_tenant_item_seq ON audit(tenant,item_id,seq);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
  BEGIN SELECT RAISE(ABORT,'audit records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
  BEGIN SELECT RAISE(ABORT,'audit records are append-only'); END;
