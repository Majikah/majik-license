import type { MajikLicense } from "../core/model/majik-license.js";
import type { AlgorithmId } from "../core/types/algorithm.js";
import type { LicenseId, SubjectId } from "../core/types/common.js";
import type { SubjectKeyBinding } from "../core/types/key.js";
import type { SubjectEnrollmentSigningProvider } from "../subject-enrollment/types.js";

/** Exact key algorithm set resolved by the issuer for this license. */
export interface RecipientKeyProvisioningRequest {
  readonly licenseId: LicenseId;
  readonly subjectId: SubjectId;
  readonly requiredAlgorithms: readonly AlgorithmId[];
}

/**
 * One-time access to provider-defined recovery material.
 *
 * MajikLicense treats the returned string as opaque: it does not interpret a
 * mnemonic format, recovery profile, language, entropy size, or derivation
 * policy. The host application must retain any provider-specific information
 * needed to restore the account through the matching key-management library.
 *
 * Implementations MUST reveal the material at most once. dispose() invalidates
 * unrevealed material. The handle MUST NOT expose enumerable secret properties
 * or a generic toJSON() method. JavaScript strings cannot be reliably zeroized.
 */
export interface OneTimeRecipientProvisioningMaterial {
  /** Must match the fingerprint on the public key binding returned by the provider. */
  readonly keyFingerprint: string;
  /** Reveal provider-defined recovery material once; callers own its interpretation and custody. */
  takeRecoveryMaterial(): string;
  /** Invalidate unrevealed recovery material and release provider-owned resources. */
  dispose(): void;
}

/** Output from the explicit publisher-custodial provisioning capability. */
export interface RecipientKeyProvisioningOutput {
  readonly publicKeyBinding: SubjectKeyBinding;
  /** Signs the SDK-built enrollment statement with this exact generated key handle. */
  readonly signingProvider: SubjectEnrollmentSigningProvider;
  readonly recoveryMaterial: OneTimeRecipientProvisioningMaterial;
}

/**
 * Separate, sensitive key-generation capability.
 *
 * This is intentionally not a MajikKeyProvider extension. Ordinary key lookup
 * and signing must not acquire a recovery-secret export path.
 */
export interface RecipientKeyProvisioningProvider {
  /** Generate a recipient key for the exact issuer-selected algorithms and return only its public binding, signing capability, and one-time material handle. */
  generateRecipientKey(
    request: RecipientKeyProvisioningRequest,
  ): Promise<RecipientKeyProvisioningOutput>;
}

/** Dedicated response for the explicit issuer-generated recipient-key flow. */
export interface GeneratedRecipientKeyIssueResult {
  readonly license: MajikLicense;
  /** The same public binding added to the selected subject in the finalized license. */
  readonly publicKeyBinding: SubjectKeyBinding;
  readonly recipientProvisioning: OneTimeRecipientProvisioningMaterial;
}
