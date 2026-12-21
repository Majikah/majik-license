import type { IsoDateTime, IssuerId, LicenseId } from "./common.js";

export interface RevocationReference {
  readonly revocationId: string;
  readonly statusUrl?: string;
}

export interface RevocationStatus {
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

export interface RevocationProvider {
  check(reference: RevocationReference, context: { readonly licenseId: LicenseId; readonly issuerId: IssuerId }): Promise<RevocationStatus>;
}
