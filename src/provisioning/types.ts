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
 * One-time access to recipient recovery material.
 *
 * Implementations MUST reveal the phrase at most once. dispose() invalidates
 * unrevealed material. JavaScript strings cannot be reliably zeroized, so the
 * caller must still treat the returned string as a credential.
 *
 * This handle MUST NOT expose an enumerable mnemonic/seed/private-key property
 * or a generic toJSON() method.
 */
export interface OneTimeRecipientProvisioningMaterial {
  readonly keyFingerprint: string;
  readonly recoveryProfileId: string;
  takeMnemonic(): string;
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
