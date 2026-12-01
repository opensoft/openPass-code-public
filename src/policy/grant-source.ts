interface GrantSource {
  eligibilityExpiresAt?: number;
  sourceRevision?: number;
}

export function grantSourceIsCurrent(grant: GrantSource, now: number): boolean {
  // The portable runtime verifies freshness from its local grant source.
  // A revision from another source requires its own authority and watermark.
  return grant.sourceRevision === undefined
    && (grant.eligibilityExpiresAt === undefined || grant.eligibilityExpiresAt > now);
}
