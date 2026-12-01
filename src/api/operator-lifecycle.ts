import type { IncomingMessage } from "node:http";
import { installVersion } from "../custody/rotate.ts";
import { disableItem, revokeGrant } from "../policy/revoke.ts";
import { identifier, readObject } from "./http.ts";
import { getGrant, getItem } from "./operator-items.ts";
import type { OperatorContext, OperatorServices } from "./operator-items.ts";
import { Problem } from "./problems.ts";

export async function rotateItem(s: OperatorServices, actor: OperatorContext, itemId: string, request: IncomingMessage) {
  const body = await readObject(request, ["expected_version_id", "secret"]);
  if (typeof body.secret !== "string") throw new Problem(400);
  const item = getItem(s.db, actor, itemId);
  if (typeof item.label === "string" && item.label.includes(body.secret)) throw new Problem(400);
  await installVersion(s, { ...actor, itemId }, { expectedVersion: identifier(body.expected_version_id) }, body.secret);
  return getItem(s.db, actor, itemId);
}

export function disableOperatorItem(s: OperatorServices, actor: OperatorContext, itemId: string) {
  disableItem(s.db, { ...actor, itemId });
  return getItem(s.db, actor, itemId);
}

export function revokeOperatorGrant(s: OperatorServices, actor: OperatorContext, itemId: string, grantId: string) {
  revokeGrant(s.db, { ...actor, itemId }, grantId);
  return getGrant(s.db, actor, itemId, grantId);
}
