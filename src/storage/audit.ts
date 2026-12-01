import { randomUUID } from "node:crypto";
import type { Store } from "./store.ts";

export type AuditOutcome = "denied" | "admitted" | "succeeded" | "failed" | "unknown";
export type AuditAction = "enroll" | "assign" | "use" | "rotate" | "disable" | "revoke";

export function appendAudit(db: Store, event: {
  tenant: string;
  actor: string;
  requestId?: string;
  itemId?: string;
  grantId?: string;
  versionId?: string;
  action: AuditAction;
  outcome: AuditOutcome;
  detail: string;
  clock: () => number;
}): void {
  db.prepare(`INSERT INTO audit(tenant,event_id,request_id,item_id,grant_id,version_id,actor,action,outcome,detail,occurred_at)
    VALUES(?,?,?,?,?,?,?,?,?,?,?)`).run(
    event.tenant, randomUUID(), event.requestId ?? null, event.itemId ?? null, event.grantId ?? null,
    event.versionId ?? null, event.actor, event.action, event.outcome, event.detail, new Date(event.clock()).toISOString(),
  );
}
