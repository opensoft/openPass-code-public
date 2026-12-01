import { appendAudit } from "./audit.ts";
import { transaction } from "./store.ts";
import type { Store } from "./store.ts";
import { Problem } from "../api/problems.ts";

export interface UseContext {
  tenant: string;
  actor: string;
  requestId: string;
  itemId: string;
  grantId: string;
  clock: () => number;
}

export function useAudit(
  db: Store, context: UseContext, outcome: "denied" | "admitted" | "failed" | "succeeded", detail: string, versionId?: string,
): void {
  const { tenant, itemId, grantId } = context;
  const storedItem = db.prepare("SELECT id FROM items WHERE tenant=? AND id=?").get(tenant, itemId);
  const storedGrant = storedItem
    ? db.prepare("SELECT id FROM grants WHERE tenant=? AND item_id=? AND id=?").get(tenant, itemId, grantId)
    : undefined;
  appendAudit(db, {
    ...context, itemId: storedItem ? String(storedItem.id) : undefined,
    grantId: storedGrant ? String(storedGrant.id) : undefined, versionId, action: "use", outcome, detail,
  });
}

export function finishUse(
  db: Store, context: UseContext, state: "succeeded" | "failed", detail: string,
): void {
  transaction(db, () => {
    const updated = db.prepare(`UPDATE uses SET state=? WHERE tenant=? AND request_id=? AND state='admitted' RETURNING version`)
      .get(state, context.tenant, context.requestId);
    if (!updated) throw new Problem(503);
    if (state === "succeeded") {
      db.prepare("UPDATE items SET last_used_at=? WHERE tenant=? AND id=?")
        .run(new Date(context.clock()).toISOString(), context.tenant, context.itemId);
    }
    useAudit(db, context, state, detail, String(updated.version));
  });
}
