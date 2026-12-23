import {
  MajikLicenseConfigurationError,
  MajikLicenseInputError,
} from "../core/errors/index.js";
import type {
  RecipientKeyRecoveryProfileDescriptor,
  RecipientKeyRecoveryProfileRequest,
} from "./types.js";

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isCanonicalText(value: unknown, maximumLength: number): value is string {
  return typeof value === "string" &&
    value.length > 0 &&
    value.length <= maximumLength &&
    value.trim() === value &&
    !/[\u0000-\u001f\u007f]/.test(value);
}

/** Validate a caller-selected opaque recovery profile request. */
export function assertRecipientKeyRecoveryProfileRequest(
  value: unknown,
): asserts value is RecipientKeyRecoveryProfileRequest {
  if (!isRecord(value) ||
      Object.getOwnPropertyNames(value).some((key) =>
        key !== "recoveryProfileId" &&
        key !== "mnemonicLanguage" &&
        key !== "entropyBits") ||
      !isCanonicalText(value.recoveryProfileId, 256) ||
      (value.mnemonicLanguage !== undefined &&
        !isCanonicalText(value.mnemonicLanguage, 32)) ||
      (value.entropyBits !== undefined &&
        value.entropyBits !== 128 &&
        value.entropyBits !== 256)) {
    throw new MajikLicenseInputError(
      "recoveryProfile must contain a canonical recoveryProfileId and optional valid mnemonicLanguage / entropyBits",
    );
  }
}

/**
 * Validate the non-secret profile descriptor returned beside a generated
 * mnemonic. This checks descriptor shape and internal parameter consistency;
 * it does not certify that an opaque profile ID is registered by Majik Key.
 */
export function assertRecipientKeyRecoveryProfileDescriptor(
  value: unknown,
): asserts value is RecipientKeyRecoveryProfileDescriptor {
  if (!isRecord(value) ||
      !isCanonicalText(value.recoveryProfileId, 256) ||
      !isCanonicalText(value.mnemonicLanguage, 32) ||
      (value.entropyBits !== 128 && value.entropyBits !== 256) ||
      (value.wordCount !== 12 && value.wordCount !== 24)) {
    throw new MajikLicenseConfigurationError(
      "Recipient recovery handle must expose a valid recovery profile descriptor",
    );
  }

  const expectedWordCount = value.entropyBits === 128 ? 12 : 24;
  if (value.wordCount !== expectedWordCount) {
    throw new MajikLicenseConfigurationError(
      "Recipient recovery profile wordCount must be 12 for 128-bit entropy or 24 for 256-bit entropy",
    );
  }
}

/** Ensure a provider honored every parameter explicitly requested by the caller. */
export function assertRecipientKeyRecoveryProfileMatches(
  request: RecipientKeyRecoveryProfileRequest | undefined,
  descriptor: RecipientKeyRecoveryProfileDescriptor,
): void {
  if (!request) return;
  if (descriptor.recoveryProfileId !== request.recoveryProfileId ||
      (request.mnemonicLanguage !== undefined &&
        descriptor.mnemonicLanguage !== request.mnemonicLanguage) ||
      (request.entropyBits !== undefined &&
        descriptor.entropyBits !== request.entropyBits)) {
    throw new MajikLicenseConfigurationError(
      "Recipient key provisioner returned a recovery profile that does not match the requested profile",
    );
  }
}
