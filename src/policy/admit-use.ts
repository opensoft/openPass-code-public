import { Problem } from "../api/problems.ts";
import { transaction } from "../storage/store.ts";
import type { Store } from "../storage/store.ts";
import { grantSourceIsCurrent } from "./grant-source.ts";
import { useAudit } from "../storage/uses.ts";
import type { UseContext } from "../storage/uses.ts";

export interface SelectedVersion {
  name: string;
  versionId: string;
  backendVersion: string;
}

export function admitUse(db: Store, context: UseContext, grant: {
  issuerGrantId: string;
  holderRef: string;
  compositionId: string;
  eligibilityExpiresAt?: number;
  sourceRevision?: number;
}, deadlines: readonly number[]): SelectedVersion {
  const result = transaction<SelectedVersion | { status: 403 | 409 | 503 }>(db, () => {
    const now = context.clock();
    if (!grantSourceIsCurrent(grant, now)) {
      useAudit(db, context, "denied", "grant_source_unavailable");
      return { status: 503 };
    }
    const { tenant, requestId, itemId, grantId } = context;
    const item = db.prepare(`SELECT i.name,i.version,v.backend_version FROM items i
      JOIN versions v ON v.tenant=i.tenant AND v.item_id=i.id AND v.id=i.version
      JOIN grants g ON g.tenant=i.tenant AND g.item_id=i.id
      WHERE i.tenant=? AND i.id=? AND i.state='active' AND v.state='active'
        AND g.id=? AND g.state='active' AND g.issuer_ref=?
        AND g.holder=? AND g.composition=? AND g.expires_at>?`).get(
      tenant, itemId, grantId, grant.issuerGrantId, grant.holderRef, grant.compositionId,
      new Date(now).toISOString(),
    );
    if (!item || deadlines.some(deadline => !Number.isFinite(deadline) || deadline <= now)) {
      useAudit(db, context, "denied", "authorization_changed");
      return { status: 403 } as const;
    }
    if (typeof item.backend_version !== "string") throw new Problem(503);
    const versionId = String(item.version);
    const inserted = db.prepare(`INSERT INTO uses(tenant,request_id,item_id,grant_id,version,actor,state)
      VALUES(?,?,?,?,?,?,'admitted') ON CONFLICT(tenant,request_id) DO NOTHING`).run(
      tenant, requestId, itemId, grantId, versionId, context.actor,
    );
    if (inserted.changes !== 1) {
      useAudit(db, context, "denied", "duplicate_request");
      return { status: 409 } as const;
    }
    useAudit(db, context, "admitted", "authorized", versionId);
    return { name: String(item.name), versionId, backendVersion: item.backend_version };
  });
  if ("status" in result) throw new Problem(result.status);
  return result;
}
