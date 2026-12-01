import { randomUUID } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { IdentityError } from "../auth/index.ts";
import type { IdentityVerifier } from "../auth/index.ts";
import { STATUS_OPERATION } from "../connector/status.ts";
import { grantSourceIsCurrent } from "../policy/grant-source.ts";
import type { StatusConnector } from "../connector/status.ts";
import type { SecretReader, SecretWriter } from "../custody/index.ts";
import { installVersion } from "../custody/rotate.ts";
import { appendAudit } from "../storage/audit.ts";
import { transaction } from "../storage/store.ts";
import type { Store } from "../storage/store.ts";
import { ID_PATTERN, readObject } from "./http.ts";
import { Problem } from "./problems.ts";

export interface OperatorContext {
  tenant: string;
  actor: string;
  clock: () => number;
  operation?: string;
}
export interface OperatorServices {
  db: Store;
  identity: IdentityVerifier;
  reader: SecretReader;
  writer: SecretWriter;
  connector: StatusConnector;
  enrollmentSecretName?: string;
}

const ITEM_COLUMNS = "id AS item_id,label,state AS status,version AS active_version_id,last_used_at";
const GRANT_COLUMNS = "id AS grant_id,holder AS holder_id,composition AS composition_id,expires_at";

export function getItem(db: Store, actor: OperatorContext, id: string) {
  const item = db.prepare(`SELECT ${ITEM_COLUMNS} FROM items WHERE tenant=? AND id=?`).get(actor.tenant, id);
  if (!item) throw new Problem(403);
  return item;
}

export function listItems(db: Store, actor: OperatorContext, params: URLSearchParams) {
  const query = params.get("query") ?? "";
  const cursor = params.get("cursor") ?? "";
  if (query.length > 128 || (cursor && !ID_PATTERN.test(cursor))) throw new Problem(400);
  const rows = db.prepare(`SELECT ${ITEM_COLUMNS} FROM items
    WHERE tenant=? AND id>? AND instr(lower(label),lower(?))>0 ORDER BY id LIMIT 51`)
    .all(actor.tenant, cursor, query);
  return { items: rows.slice(0, 50), next_cursor: rows.length > 50 ? rows[49]?.item_id : null };
}

export function getGrant(db: Store, actor: OperatorContext, itemId: string, id: string) {
  const result = db.prepare(`SELECT ${GRANT_COLUMNS},
    CASE WHEN state='active' AND expires_at<=? THEN 'expired' ELSE state END AS status
    FROM grants WHERE tenant=? AND item_id=? AND id=?`).get(
    new Date(actor.clock()).toISOString(), actor.tenant, itemId, id,
  );
  if (!result) throw new Problem(403);
  return { ...result, operation: actor.operation ?? STATUS_OPERATION };
}

export function listGrants(db: Store, actor: OperatorContext, itemId: string, params: URLSearchParams) {
  getItem(db, actor, itemId);
  const cursor = params.get("cursor") ?? "";
  if (cursor && !ID_PATTERN.test(cursor)) throw new Problem(400);
  const rows = db.prepare(`SELECT ${GRANT_COLUMNS},
    CASE WHEN state='active' AND expires_at<=? THEN 'expired' ELSE state END AS status
    FROM grants WHERE tenant=? AND item_id=? AND id>? ORDER BY id LIMIT 51`)
    .all(new Date(actor.clock()).toISOString(), actor.tenant, itemId, cursor);
  return {
    items: rows.slice(0, 50).map(grant => ({ ...grant, operation: actor.operation ?? STATUS_OPERATION })),
    next_cursor: rows.length > 50 ? rows[49]?.grant_id : null,
  };
}

export async function enrollItem(services: OperatorServices, actor: OperatorContext, request: IncomingMessage) {
  const { label, secret } = await readObject(request, ["label", "secret"]);
  if (typeof label !== "string" || !label.trim() || label.length > 128
    || /[\u0000-\u001f\u007f]/.test(label) || typeof secret !== "string" || label.includes(secret)) {
    throw new Problem(400);
  }
  const itemId = await installVersion(services, { ...actor, itemId: randomUUID() }, {
    label: label.trim(), name: services.enrollmentSecretName,
  }, secret);
  return getItem(services.db, actor, itemId);
}

export async function assignGrant(
  services: OperatorServices, actor: OperatorContext, itemId: string, request: IncomingMessage,
) {
  const body = await readObject(request, ["issuer_grant_reference"], 1024);
  const reference = body.issuer_grant_reference;
  if (typeof reference !== "string" || !ID_PATTERN.test(reference)) throw new Problem(400);
  getItem(services.db, actor, itemId);
  let grant;
  try {
    grant = await services.identity.verifyGrant(reference, itemId, services.connector.destination, reference);
  } catch (error) {
    if (error instanceof IdentityError) {
      appendAudit(services.db, { ...actor, itemId, action: "assign", outcome: "denied", detail: error.reason });
      throw new Problem(error.code === "dependency_unavailable" ? 503 : 403);
    }
    throw error;
  }
  const id = randomUUID();
  transaction(services.db, () => {
    const item = getItem(services.db, actor, itemId);
    const now = actor.clock();
    if (!grantSourceIsCurrent(grant, now)) throw new Problem(503);
    if (item.status !== "active" || grant.expiresAt <= now) throw new Problem(403);
    const inserted = services.db.prepare(`INSERT INTO grants(tenant,id,item_id,issuer_ref,holder,composition,expires_at,state)
      VALUES(?,?,?,?,?,?,?,'active') ON CONFLICT(tenant,issuer_ref) DO NOTHING`).run(
      actor.tenant, id, itemId, grant.issuerGrantId, grant.holderRef, grant.compositionId, new Date(grant.expiresAt).toISOString(),
    );
    if (inserted.changes !== 1) throw new Problem(409);
    appendAudit(services.db, { ...actor, itemId, grantId: id, action: "assign", outcome: "succeeded", detail: "assigned" });
  });
  return getGrant(services.db, actor, itemId, id);
}
