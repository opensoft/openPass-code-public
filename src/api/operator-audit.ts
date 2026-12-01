import type { Store } from "../storage/store.ts";
import type { OperatorContext } from "./operator-items.ts";
import { ID_PATTERN } from "./http.ts";
import { Problem } from "./problems.ts";

export function listAudit(db: Store, actor: OperatorContext, params: URLSearchParams) {
  const item = params.get("item_id");
  const cursor = params.get("cursor");
  if ((item !== null && !ID_PATTERN.test(item)) || (cursor !== null && (!/^\d{1,15}$/.test(cursor)))) {
    throw new Problem(400);
  }
  const rows = db.prepare(`SELECT seq,event_id,request_id,item_id,grant_id,version_id,actor AS actor_id,action,outcome,occurred_at
    FROM audit WHERE tenant=? AND (? IS NULL OR item_id=?) AND (? IS NULL OR seq<?)
    ORDER BY seq DESC LIMIT 51`).all(actor.tenant, item, item, cursor, cursor === null ? null : Number(cursor));
  return {
    items: rows.slice(0, 50).map(({ seq: _seq, ...event }) => event),
    next_cursor: rows.length > 50 ? String(rows[49]?.seq) : null,
  };
}
