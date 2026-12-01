import { createLocalJWKSet, jwtVerify } from "jose";
import type { JSONWebKeySet } from "jose";
import { STATUS_OPERATION } from "../connector/status.ts";

export type IdentityReason = "identity_invalid" | "grant_invalid" | "grant_source_unavailable"
  | "proof_missing" | "proof_invalid";

export class IdentityError extends Error {
  readonly code: "unauthenticated" | "access_refused" | "dependency_unavailable";
  readonly reason: IdentityReason;

  constructor(reason: IdentityReason) {
    super(reason);
    this.name = "IdentityError";
    this.reason = reason;
    this.code = reason === "identity_invalid" ? "unauthenticated"
      : reason === "grant_source_unavailable" ? "dependency_unavailable" : "access_refused";
  }
}

export interface IdentityConfig {
  tenantId: string;
  environment: string;
  operatorIssuer: string;
  operatorSubject: string;
  operatorAudience: string;
  operatorRole: string;
  workloadIssuer: string;
  workloadSubject: string;
  brokerAudience: string;
  grantIssuer: string;
  holderRef: string;
  walletRef: string;
  compositionId: string;
  operatorJwks: JSONWebKeySet;
  workloadJwks: JSONWebKeySet;
  grantJwks: JSONWebKeySet;
  walletJwks: JSONWebKeySet;
}

// The trusted adapter resolves current state anew for assignment and every exercise.
// A revoked/missing reference returns null. Temporary failure rejects.
export type GrantResolver = (reference: string, signal: AbortSignal) =>
  Promise<string | { assertion: string; eligibilityExpiresAt: number; sourceRevision?: number } | null>;

export interface ExerciseBinding {
  grantId: string;
  requestId: string;
  itemId: string;
  operation: string;
  destination: string;
}

const maxTokenLength = 16_384;
const grantLookupTimeoutMs = 2_000;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function boundedText(value: unknown, limit: number): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= limit;
}

function exactRecord(value: unknown, keys: readonly string[]): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
}

function singleton(value: unknown, expected: string): boolean {
  return Array.isArray(value) && value.length === 1 && value[0] === expected;
}

function configureKeys(jwks: JSONWebKeySet, enrolledKeys: Set<string>) {
  if (!Array.isArray(jwks.keys) || jwks.keys.length === 0) throw new Error("invalid_identity_keys");
  for (const key of jwks.keys) {
    if (key.kty !== "EC" || key.crv !== "P-256" || key.d !== undefined
      || (key.alg !== undefined && key.alg !== "ES256") || (key.use !== undefined && key.use !== "sig")) {
      throw new Error("invalid_identity_keys");
    }
    for (const coordinate of [key.x, key.y]) {
      if (typeof coordinate !== "string" || coordinate.length !== 43
        || Buffer.from(coordinate, "base64url").toString("base64url") !== coordinate) {
        throw new Error("invalid_identity_keys");
      }
    }
    // Compare public material, since the same key can be published with another kid.
    const publicPoint = key.x + "." + key.y;
    if (enrolledKeys.has(publicPoint)) throw new Error("shared_identity_key");
    enrolledKeys.add(publicPoint);
  }
  return createLocalJWKSet(jwks);
}

function epochSeconds(value: unknown): value is number {
  return typeof value === "number" && value >= 0 && Number.isSafeInteger(value)
    && Number.isSafeInteger(value * 1000);
}

const timestamp = /^(\d{4}-\d{2}-\d{2})T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function expiry(value: unknown): number {
  if (typeof value !== "string" || value.length > 64) return NaN;
  const date = timestamp.exec(value)?.[1];
  if (!date) return NaN;
  const midnight = new Date(date + "T00:00:00Z");
  if (!Number.isFinite(midnight.valueOf()) || midnight.toISOString().slice(0, 10) !== date) return NaN;
  return Date.parse(value);
}

export function createIdentityVerifier(
  config: IdentityConfig, resolveGrant: GrantResolver, clock = Date.now,
  { operation = STATUS_OPERATION, stagingWorkload }: {
    operation?: string; stagingWorkload?: (token: string) => Promise<number>;
  } = {},
) {
  const ids = { ...config };
  const keys = new Set<string>();
  const operatorKey = configureKeys(ids.operatorJwks, keys);
  const workloadKey = stagingWorkload ? undefined : configureKeys(ids.workloadJwks, keys);
  const grantKey = configureKeys(ids.grantJwks, keys);
  const walletKey = configureKeys(ids.walletJwks, keys);
  for (const value of [ids.tenantId, ids.environment, ids.operatorIssuer, ids.operatorSubject,
    ids.operatorAudience, ids.operatorRole, ids.workloadIssuer, ids.workloadSubject, ids.brokerAudience,
    ids.grantIssuer, ids.holderRef, ids.walletRef, ids.compositionId]) {
    if (!boundedText(value, 2048)) throw new Error("invalid_identity_configuration");
  }

  async function verify(token: string, key: ReturnType<typeof createLocalJWKSet>,
    issuer: string, subject: string, audience: string, reason: IdentityReason, maxLifetime?: number) {
    try {
      if (!boundedText(token, maxTokenLength)) throw new IdentityError(reason);
      const now = clock();
      if (!Number.isSafeInteger(now)) throw new IdentityError(reason);
      const { payload } = await jwtVerify(token, key, {
        algorithms: ["ES256"], issuer, subject, audience, currentDate: new Date(now),
        requiredClaims: ["iss", "sub", "aud", "iat", "exp", "tenant_id"],
      });
      if (payload.aud !== audience || payload.tenant_id !== ids.tenantId
        || !epochSeconds(payload.iat) || !epochSeconds(payload.exp)
        || payload.iat * 1000 > now || payload.exp <= payload.iat
        || (maxLifetime !== undefined && payload.exp - payload.iat > maxLifetime)) {
        throw new IdentityError(reason);
      }
      return { payload, expiresAt: payload.exp * 1000 };
    } catch {
      throw new IdentityError(reason);
    }
  }

  return {
    operation,
    async verifyOperator(assertion: string, expectedNonce?: string) {
      const { payload, expiresAt } = await verify(assertion, operatorKey, ids.operatorIssuer,
        ids.operatorSubject, ids.operatorAudience, "identity_invalid");
      if ((payload.azp !== undefined && payload.azp !== ids.operatorAudience)
        || payload.role !== ids.operatorRole || (expectedNonce !== undefined
        && (!boundedText(expectedNonce, 256) || payload.nonce !== expectedNonce))) {
        throw new IdentityError("identity_invalid");
      }
      return { tenantId: ids.tenantId, subject: ids.operatorSubject, role: ids.operatorRole, expiresAt };
    },

    async verifyWorkload(token: string) {
      let expiresAt: number;
      if (stagingWorkload) {
        try {
          expiresAt = await stagingWorkload(token);
          if (!Number.isSafeInteger(expiresAt) || expiresAt <= clock()) throw new Error("Workload expired");
        } catch {
          throw new IdentityError("identity_invalid");
        }
      } else {
        if (!workloadKey) throw new IdentityError("identity_invalid");
        const verified = await verify(token, workloadKey, ids.workloadIssuer,
          ids.workloadSubject, ids.brokerAudience, "identity_invalid");
        if (verified.payload.composition_id !== ids.compositionId) throw new IdentityError("identity_invalid");
        expiresAt = verified.expiresAt;
      }
      return { tenantId: ids.tenantId, subject: ids.workloadSubject, holderRef: ids.holderRef,
        walletRef: ids.walletRef, compositionId: ids.compositionId, expiresAt };
    },

    async verifyGrant(reference: string, itemId: string, destination: string, expectedIssuerGrantId?: string) {
      if (!boundedText(reference, 256) || !boundedText(itemId, 128) || !boundedText(destination, 2048)) {
        throw new IdentityError("grant_invalid");
      }
      const controller = new AbortController();
      const deadline = Promise.withResolvers<never>();
      const timer = setTimeout(() => {
        deadline.reject(new IdentityError("grant_source_unavailable"));
        controller.abort();
      }, grantLookupTimeoutMs);
      let resolved;
      try {
        resolved = await Promise.race([resolveGrant(reference, controller.signal), deadline.promise]);
      } catch {
        throw new IdentityError("grant_source_unavailable");
      } finally {
        clearTimeout(timer);
      }
      if (!resolved) throw new IdentityError("grant_invalid");
      const eligibilityExpiresAt = typeof resolved === "string" ? undefined : resolved.eligibilityExpiresAt;
      const sourceRevision = typeof resolved === "string" ? undefined : resolved.sourceRevision;
      const assertion = typeof resolved === "string" ? resolved : resolved.assertion;
      const verified = await verify(assertion, grantKey, ids.grantIssuer, ids.holderRef,
        ids.brokerAudience, "grant_invalid");
      const { grant, composition_id, environment } = verified.payload;
      if (composition_id !== ids.compositionId || environment !== ids.environment
        || verified.payload.destination !== destination
        || !exactRecord(grant, ["schema_version", "kind", "grant_id", "audience", "scope", "expires_at", "state"])
        || grant.schema_version !== 1 || grant.kind !== "xfactory_wallet_grant" || grant.state !== "active"
        || !boundedText(grant.grant_id, 128)
        || (expectedIssuerGrantId !== undefined && grant.grant_id !== expectedIssuerGrantId)
        || !exactRecord(grant.audience, ["wallet_ref", "holder_ref"])
        || grant.audience.wallet_ref !== ids.walletRef || grant.audience.holder_ref !== ids.holderRef
        || !exactRecord(grant.scope, ["acts", "objects", "authority_tier"])
        || grant.scope.authority_tier !== "attest" || !singleton(grant.scope.acts, operation)
        || !singleton(grant.scope.objects, itemId)) {
        throw new IdentityError("grant_invalid");
      }
      const expiresAt = Math.min(expiry(grant.expires_at), verified.expiresAt);
      const now = clock();
      if (typeof resolved !== "string" && (!Number.isSafeInteger(eligibilityExpiresAt)
        || eligibilityExpiresAt === undefined || eligibilityExpiresAt <= now)) {
        throw new IdentityError("grant_source_unavailable");
      }
      if (!Number.isFinite(expiresAt) || expiresAt <= now) throw new IdentityError("grant_invalid");
      return { issuerGrantId: grant.grant_id, tenantId: ids.tenantId, holderRef: ids.holderRef,
        walletRef: ids.walletRef, compositionId: ids.compositionId, operation, itemId, destination,
        environment: ids.environment, audience: ids.brokerAudience, expiresAt,
        ...(eligibilityExpiresAt === undefined ? {} : { eligibilityExpiresAt }),
        ...(sourceRevision === undefined ? {} : { sourceRevision }) };
    },

    async verifyExercise(proof: string | undefined, request: ExerciseBinding) {
      if (proof === undefined) throw new IdentityError("proof_missing");
      const { payload, expiresAt } = await verify(proof, walletKey, ids.walletRef, ids.holderRef,
        ids.brokerAudience, "proof_invalid", 60);
      if (!uuid.test(request.requestId) || !boundedText(request.itemId, 128)
        || !boundedText(request.grantId, 128) || !boundedText(request.destination, 2048)
        || request.operation !== operation || payload.wallet_ref !== ids.walletRef
        || payload.composition_id !== ids.compositionId || payload.request_id !== request.requestId
        || payload.grant_id !== request.grantId || payload.item_id !== request.itemId
        || payload.operation !== operation || payload.destination !== request.destination) {
        throw new IdentityError("proof_invalid");
      }
      return { expiresAt };
    },
  };
}

export type IdentityVerifier = ReturnType<typeof createIdentityVerifier>;
