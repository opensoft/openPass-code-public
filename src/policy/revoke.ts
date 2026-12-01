import { Problem } from "../api/problems.ts";
import { appendAudit } from "../storage/audit.ts";
import { transaction } from "../storage/store.ts";
import type { Store } from "../storage/store.ts";
import type { ChangeContext } from "../storage/versions.ts";

export function disableItem(db: Store, context: ChangeContext): void {
  transaction(db, () => {
    const changed = db.prepare("UPDATE items SET state='disabled' WHERE tenant=? AND id=?")
      .run(context.tenant, context.itemId);
    if (changed.changes !== 1) throw new Problem(403);
    appendAudit(db, { ...context, action: "disable", outcome: "succeeded", detail: "disabled" });
  });
}

export function revokeGrant(db: Store, context: ChangeContext, grantId: string): void {
  transaction(db, () => {
    const changed = db.prepare("UPDATE grants SET state='revoked' WHERE tenant=? AND item_id=? AND id=?")
      .run(context.tenant, context.itemId, grantId);
    if (changed.changes !== 1) throw new Problem(403);
    appendAudit(db, { ...context, grantId, action: "revoke", outcome: "succeeded", detail: "revoked" });
  });
}
