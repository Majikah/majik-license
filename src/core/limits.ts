import { MajikLicenseInputError, MajikLicenseLimitError } from "./errors/index.js";

/** Configurable parsing and validation bounds for license documents, payloads, and nested values. */
export interface LicenseLimits {
  readonly maxDocumentBytes: number;
  readonly maxPayloadBytes: number;
  readonly maxSubjects: number;
  readonly maxSignatureProofs: number;
  readonly maxEntitlementsPerCollection: number;
  readonly maxMetadataStringBytes: number;
  readonly maxNestingDepth: number;
  readonly maxExtensions: number;
  readonly maxNodes: number;
}

/** Protocol hard ceilings that configured license limits can never exceed. */
export const HARD_LICENSE_LIMITS: LicenseLimits = Object.freeze({
  maxDocumentBytes: 16 * 1024 * 1024,
  maxPayloadBytes: 8 * 1024 * 1024,
  maxSubjects: 1_024,
  maxSignatureProofs: 1_024,
  maxEntitlementsPerCollection: 4_096,
  maxMetadataStringBytes: 16 * 1024,
  maxNestingDepth: 16,
  maxExtensions: 64,
  maxNodes: 100_000,
});

/** Default bounds applied when no per-SDK or per-factory limit overrides are supplied. */
export const DEFAULT_LICENSE_LIMITS: LicenseLimits = HARD_LICENSE_LIMITS;

/** Maximum signed subject-session proof age permitted by MJKLIC V1. */
export const MAX_SUBJECT_SESSION_PROOF_AGE_SECONDS = 24 * 60 * 60;

/** Validate and freeze requested limit overrides against the protocol hard ceilings. */
export function resolveLicenseLimits(
  overrides: Partial<LicenseLimits> = {},
): LicenseLimits {
  if (overrides === null || typeof overrides !== "object" || Array.isArray(overrides)) {
    throw new MajikLicenseInputError("limits must be a plain object");
  }

  for (const key of Object.keys(overrides)) {
    if (!Object.hasOwn(HARD_LICENSE_LIMITS, key)) {
      throw new MajikLicenseInputError(`Unknown license limit: ${key}`);
    }
  }

  const resolved = { ...DEFAULT_LICENSE_LIMITS };
  for (const [key, value] of Object.entries(overrides)) {
    if (!Number.isSafeInteger(value) || (value as number) <= 0) {
      throw new MajikLicenseInputError(`${key} must be a positive safe integer`);
    }
    const maximum = HARD_LICENSE_LIMITS[key as keyof LicenseLimits];
    if ((value as number) > maximum) {
      throw new MajikLicenseLimitError(`${key} cannot exceed the protocol hard ceiling`, {
        context: { limit: key, requested: value as number, maximum },
      });
    }
    (resolved as Record<keyof LicenseLimits, number>)[key as keyof LicenseLimits] = value as number;
  }

  return Object.freeze(resolved);
}
