import type { IncomingMessage } from "node:http";
import { IdentityError } from "../auth/index.ts";
import type { IdentityVerifier } from "../auth/index.ts";
import type { StatusConnector } from "../connector/status.ts";
import type { SecretReader } from "../custody/index.ts";
import { admitUse } from "../policy/admit-use.ts";
import type { Store } from "../storage/store.ts";
import { finishUse, useAudit } from "../storage/uses.ts";
import type { UseContext } from "../storage/uses.ts";
import { ID_PATTERN, UUID_PATTERN, readObject } from "./http.ts";
import { Problem } from "./problems.ts";

export interface AgentServices {
  db: Store;
  identity: IdentityVerifier;
  reader: SecretReader;
  connector: StatusConnector;
  clock: () => number;
}

function identityStatus(error: IdentityError): 401 | 403 | 503 {
  if (error.code === "unauthenticated") return 401;
  if (error.code === "dependency_unavailable") return 503;
  return 403;
}

export async function executeAgentUse(
  s: AgentServices, request: IncomingMessage, setRequestId: (id: string) => void,
) {
  const operation = s.identity.operation;
  const body = await readObject(request, ["request_id", "item_id", "grant_id", "operation"], 2048);
  if (typeof body.request_id !== "string" || !UUID_PATTERN.test(body.request_id)
    || typeof body.item_id !== "string" || !ID_PATTERN.test(body.item_id)
    || typeof body.grant_id !== "string" || !ID_PATTERN.test(body.grant_id)
    || body.operation !== operation) throw new Problem(400);
  const requestId = body.request_id.toLowerCase();
  setRequestId(requestId);
  const proof = request.headers["x-openpass-wallet-proof"];
  const bearer = /^Bearer ([A-Za-z0-9._-]{1,8192})$/.exec(request.headers.authorization ?? "")?.[1] ?? "";
  let context: UseContext | undefined;
  let verified;
  try {
    const actor = await s.identity.verifyWorkload(bearer);
    context = {
      tenant: actor.tenantId, actor: actor.holderRef, requestId, itemId: body.item_id,
      grantId: body.grant_id, clock: s.clock,
    };
    const exercise = await s.identity.verifyExercise(typeof proof === "string" ? proof : undefined, {
      grantId: body.grant_id, requestId: body.request_id, itemId: body.item_id, operation,
      destination: s.connector.destination,
    });
    const row = s.db.prepare(`SELECT issuer_ref FROM grants
      WHERE tenant=? AND item_id=? AND id=? AND state='active'`)
      .get(actor.tenantId, body.item_id, body.grant_id);
    if (!row) {
      useAudit(s.db, context, "denied", "assignment_unavailable");
      throw new Problem(403);
    }
    const issuerRef = String(row.issuer_ref);
    const grant = await s.identity.verifyGrant(issuerRef, body.item_id, s.connector.destination, issuerRef);
    verified = { grant, deadlines: [actor.expiresAt, grant.expiresAt, exercise.expiresAt] };
  } catch (error) {
    if (error instanceof IdentityError) {
      if (context) useAudit(s.db, context, "denied", error.reason);
      throw new Problem(identityStatus(error));
    }
    throw error;
  }
  const selection = admitUse(s.db, context, verified.grant, verified.deadlines);
  let status;
  try {
    const secret = await s.reader.read(selection.name, selection.backendVersion);
    status = await s.connector.read(secret);
  } catch (error) {
    finishUse(s.db, context, "failed", error instanceof Problem ? "upstream_failure" : "custody_unavailable");
    throw error;
  }
  finishUse(s.db, context, "succeeded", "succeeded");
  return { request_id: requestId, status };
}
