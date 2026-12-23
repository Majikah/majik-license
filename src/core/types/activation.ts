import type { IsoDateTime, IssuerId, JsonObject, KeyFingerprint, LicenseId, SubjectId } from "./common.js";
import type { AlgorithmId } from "./algorithm.js";
import type { LicenseDigest } from "./proofs.js";
import type { SubjectKeyBinding } from "./key.js";

/** Activation is independent from document validity/finalization and acceptance. */
export type ActivationStatus =
  | "not-required"
  | "required"
  | "activated"
  | "invalid";

/** Issuer-signed activation requirement. Receipt handling is a separate service boundary. */
export type LicenseActivationPolicyV1 =
  | { readonly mode: "none" }
  | { readonly mode: "required" };


/** Activation authority is resolved through independent trust or issuer delegation. */
export interface ActivationAuthorityDescriptor {
  readonly authorityId: string;
  readonly keyId: string;
}

/** V1 upper bound for activation-time recipient-key enrollment challenges. */
export const MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS = 300;

/** Canonical, transient statement signed by a recipient during activation-time first-key enrollment. */
export interface ActivationRecipientKeyProofStatementV1 {
  readonly protocolVersion: 1;
  readonly payloadSchemaVersion: 1;
  readonly containerVersion: 1;
  readonly purpose: "enroll-recipient-key-at-activation";
  readonly licenseId: LicenseId;
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly issuerId: IssuerId;
  readonly activationAuthority: ActivationAuthorityDescriptor;
  readonly subjectId: SubjectId;
  readonly recipientKeyFingerprint: KeyFingerprint;
  readonly recipientKeyBindingDigest: LicenseDigest;
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly challengeId: string;
  /** Exactly 32 cryptographically random bytes issued by the activation state provider. */
  readonly nonce: Uint8Array;
  readonly challengeIssuedAt: IsoDateTime;
  readonly challengeExpiresAt: IsoDateTime;
  readonly provedAt: IsoDateTime;
}

/**
 * Separate signed activation artifact. It is never embedded in the immutable
 * .mjklic document or its proof bundle.
 */
export interface ActivationReceiptStatementV1 {
  readonly protocolVersion: 1;
  readonly payloadSchemaVersion: 1;
  readonly containerVersion: 1;
  readonly purpose: "activate-license";
  readonly licenseId: LicenseId;
  /** Digest of the exact finalized .mjklic bytes, not only the payload. */
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly issuerId: IssuerId;
  readonly activationAuthority: ActivationAuthorityDescriptor;
  readonly subjectId: SubjectId;
  /** Full public binding attested for this subject at activation; never private material. */
  readonly recipientKeyBinding: SubjectKeyBinding;
  readonly recipientKeyFingerprint: KeyFingerprint;
  /** Exact activation-authority algorithm set used for this receipt signature. */
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly deviceKeyFingerprint?: KeyFingerprint;
  readonly activationId: string;
  readonly challengeId: string;
  readonly activatedAt: IsoDateTime;
  readonly expiresAt?: IsoDateTime;
  readonly seatReference?: string;
  readonly activationScope?: string;
}

/** Detached, authority-signed activation receipt. It is stored and delivered separately from the immutable license document. */
export interface ActivationReceiptV1 {
  readonly format: "MJKLIC-ACTIVATION-RECEIPT";
  readonly version: 1;
  readonly statement: ActivationReceiptStatementV1;
  readonly authoritySignature: JsonObject;
}
