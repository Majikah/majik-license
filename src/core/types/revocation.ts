import type { IsoDateTime, IssuerId, LicenseId } from "./common.js";

export const DEFAULT_REVOCATION_STATUS_MAX_AGE_SECONDS = 300;
export const MAX_REVOCATION_STATUS_MAX_AGE_SECONDS = 86_400;

export interface RevocationReference {
  readonly revocationId: string;
  readonly statusUrl?: string;
}

/**
 * Status from the independently configured RevocationProvider.
 * The provider is a trusted infrastructure boundary; callers must still
 * check identity, status age, expiry, and context before accepting it.
 */
export interface RevocationStatus {
  readonly revocationId: string;
  readonly licenseId: LicenseId;
  readonly issuerId: IssuerId;
  readonly status: "good" | "revoked" | "unknown";
  readonly checkedAt: IsoDateTime;
  readonly expiresAt: IsoDateTime;
}

/** Signed relationship metadata for explicit license amendments and revocation. */
export type LicenseRelationship =
  | { readonly kind: "supersedes"; readonly licenseId: LicenseId; readonly reason?: string }
  | { readonly kind: "revokes"; readonly licenseId: LicenseId; readonly reason?: string };

export interface RevocationCheckContext {
  readonly licenseId: LicenseId;
  readonly issuerId: IssuerId;
  readonly now: IsoDateTime;
  readonly maximumStatusAgeSeconds: number;
}

export interface RevocationProvider {
  /** Must resolve the supplied reference using an independently trusted source. */
  check(reference: RevocationReference, context: RevocationCheckContext): Promise<RevocationStatus>;
}
