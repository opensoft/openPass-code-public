import { Problem } from "../api/problems.ts";
import type { StatusConnector } from "../connector/status.ts";
import type { Store } from "../storage/store.ts";
import { activateVersion, failVersion, recordBackendVersion, stageVersion } from "../storage/versions.ts";
import type { ChangeContext, VersionChange } from "../storage/versions.ts";
import type { SecretReader, SecretWriter } from "./index.ts";

export async function installVersion(
  services: { db: Store; reader: SecretReader; writer: SecretWriter; connector: StatusConnector },
  actor: ChangeContext,
  item: VersionChange,
  secret: string,
): Promise<string> {
  if (!/^[A-Za-z0-9._~+/=-]{1,4096}$/.test(secret)) throw new Problem(400);
  const stage = stageVersion(services.db, actor, item);
  let detail = "write_unconfirmed";
  try {
    const version = await services.writer.write(stage.name, secret);
    recordBackendVersion(services.db, actor, stage, version);
    detail = "validation_failed";
    const candidate = await services.reader.read(stage.name, version);
    await services.connector.read(candidate);
    detail = "activation_conflict";
    activateVersion(services.db, actor, stage);
    return stage.itemId;
  } catch (error) {
    failVersion(services.db, actor, stage, detail);
    throw error;
  }
}
