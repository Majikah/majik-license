import type { MajikLicense } from "../core/model/majik-license.js";
import type { AlgorithmId } from "../core/types/algorithm.js";
import type { LicenseId, SubjectId } from "../core/types/common.js";
import type { SubjectKeyBinding } from "../core/types/key.js";
import type { SubjectEnrollmentSigningProvider } from "../subject-enrollment/types.js";

/**
 * Opaque provider-declared recovery profile selection.
 *
 * The SDK does not interpret the identifier or certify that a profile is
 * registered by Majik Key. It only forwards this selection and validates the
 * descriptor returned by the provider. Profile semantics remain owned by the
 * key library that implements them.
 */
export interface RecipientKeyRecoveryProfileRequest {
  readonly recoveryProfileId: string;
  readonly mnemonicLanguage?: string;
  readonly entropyBits?: 128 | 256;
}

/** Non-secret metadata required to interpret a one-time recovery phrase. */
export interface RecipientKeyRecoveryProfileDescriptor {
  /** Opaque, versioned identifier declared by the key-generation provider. */
  readonly recoveryProfileId: string;
  /** Canonical language identifier used to generate and validate the mnemonic. */
  readonly mnemonicLanguage: string;
  /** BIP-39 source entropy size. */
  readonly entropyBits: 128 | 256;
  /** Must be 12 for 128-bit entropy or 24 for 256-bit entropy. */
  readonly wordCount: 12 | 24;
}

/** Exact key algorithm set resolved by the issuer for this license. */
export interface RecipientKeyProvisioningRequest {
  readonly licenseId: LicenseId;
  readonly subjectId: SubjectId;
  readonly requiredAlgorithms: readonly AlgorithmId[];
  /** Optional explicit profile request; omitted means the provider selects its default. */
  readonly recoveryProfile?: RecipientKeyRecoveryProfileRequest;
}

/**
 * One-time access to recipient recovery material.
 *
 * Implementations MUST reveal the phrase at most once. dispose() invalidates
 * unrevealed material. JavaScript strings cannot be reliably zeroized, so the
 * caller must still treat the returned string as a credential.
 *
 * This handle MUST NOT expose an enumerable mnemonic/seed/private-key property
 * or a generic toJSON() method. Recovery profile fields are public metadata.
 */
export interface OneTimeRecipientProvisioningMaterial extends RecipientKeyRecoveryProfileDescriptor {
  readonly keyFingerprint: string;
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
