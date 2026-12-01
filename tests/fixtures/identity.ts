import { randomUUID } from "node:crypto";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import type { JSONWebKeySet, JWTPayload } from "jose";

export const syntheticIdentities = Object.freeze({
  tenantId: "tenant-synthetic",
  environment: "synthetic",
  operatorIssuer: "https://operator.openpass.invalid",
  operatorSubject: "operator-synthetic",
  operatorAudience: "openpass-synthetic-operator",
  operatorRole: "operator",
  workloadIssuer: "https://workload.openpass.invalid",
  workloadSubject: "workload-synthetic",
  brokerAudience: "openpass-synthetic-broker",
  grantIssuer: "https://wallet-issuer.openpass.invalid",
  holderRef: "agent:synthetic-holder",
  walletRef: "wallet:synthetic-agent",
  compositionId: "sha256:synthetic-composition",
  operation: "service-status",
});

type GrantInput = { itemId: string; issuerGrantId: string; destination: string };
type ExerciseInput = { itemId: string; grantId: string; requestId: string; destination: string };

async function createSigner(name: string) {
  const { publicKey, privateKey } = await generateKeyPair("ES256");
  const kid = `${name}-${randomUUID()}`;
  const jwks: JSONWebKeySet = {
    keys: [{ ...await exportJWK(publicKey), kid, use: "sig", alg: "ES256" }],
  };
  return {
    jwks,
    sign: (payload: JWTPayload) => new SignJWT(payload)
      .setProtectedHeader({ alg: "ES256", typ: "JWT", kid })
      .sign(privateKey),
  };
}

export async function createIdentityFixture(clock: () => number = Date.now) {
  const [operator, workload, grantIssuer, wallet] = await Promise.all([
    createSigner("operator"),
    createSigner("workload"),
    createSigner("grant-issuer"),
    createSigner("wallet"),
  ]);
  const ids = syntheticIdentities;

  function timedClaims(iss: string, sub: string, aud: string, lifetimeSeconds = 300) {
    const iat = Math.floor(clock() / 1000);
    return { iss, sub, aud, iat, exp: iat + lifetimeSeconds };
  }

  return {
    ids,
    operatorJwks: operator.jwks,
    workloadJwks: workload.jwks,
    grantJwks: grantIssuer.jwks,
    walletJwks: wallet.jwks,
    signOperator(overrides: JWTPayload = {}) {
      return operator.sign({
        ...timedClaims(ids.operatorIssuer, ids.operatorSubject, ids.operatorAudience),
        tenant_id: ids.tenantId,
        role: ids.operatorRole,
        ...overrides,
      });
    },
    signWorkload(overrides: JWTPayload = {}) {
      return workload.sign({
        ...timedClaims(ids.workloadIssuer, ids.workloadSubject, ids.brokerAudience),
        tenant_id: ids.tenantId,
        composition_id: ids.compositionId,
        ...overrides,
      });
    },
    signGrant({ itemId, issuerGrantId, destination }: GrantInput, overrides: JWTPayload = {}) {
      const claims = timedClaims(ids.grantIssuer, ids.holderRef, ids.brokerAudience);
      return grantIssuer.sign({
        ...claims,
        tenant_id: ids.tenantId,
        composition_id: ids.compositionId,
        environment: ids.environment,
        destination,
        grant: {
          schema_version: 1,
          kind: "xfactory_wallet_grant",
          grant_id: issuerGrantId,
          audience: { wallet_ref: ids.walletRef, holder_ref: ids.holderRef },
          scope: { acts: [ids.operation], objects: [itemId], authority_tier: "attest" },
          expires_at: new Date(claims.exp * 1000).toISOString(),
          state: "active",
        },
        ...overrides,
      });
    },
    signExercise({ itemId, grantId, requestId, destination }: ExerciseInput, overrides: JWTPayload = {}) {
      return wallet.sign({
        ...timedClaims(ids.walletRef, ids.holderRef, ids.brokerAudience, 30),
        tenant_id: ids.tenantId,
        composition_id: ids.compositionId,
        wallet_ref: ids.walletRef,
        grant_id: grantId,
        item_id: itemId,
        operation: ids.operation,
        request_id: requestId,
        destination,
        ...overrides,
      });
    },
  };
}
