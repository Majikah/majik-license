import { resolveSignatureAlgorithms } from "@majikah/majik-signature";
import type { KeyId } from "@majikah/majik-key";
import { MajikLicenseInputError } from "../../core/errors/index.js";

/**
 * Resolve string-form MJKLIC algorithm identifiers to the KeyId type returned
 * by Majik Signature's authoritative registry. This is a checked conversion,
 * not a cast: unknown, duplicate, empty, or non-signature identifiers fail.
 */
export function toMajikKeyIds(
  algorithmIds: readonly string[],
  field = "requiredAlgorithms",
): readonly KeyId[] {
  if (!Array.isArray(algorithmIds) || algorithmIds.length === 0) {
    throw new MajikLicenseInputError(`${field} must be a non-empty algorithm list`);
  }
  const requested: string[] = Array.from(algorithmIds);
  let handlers: ReturnType<typeof resolveSignatureAlgorithms>;
  try {
    handlers = resolveSignatureAlgorithms(requested);
  } catch (error) {
    throw new MajikLicenseInputError(`${field} contains an unsupported signature algorithm`, {
      cause: error,
    });
  }

  const resolved = requested.map((algorithmId: string) => {
    const handler = handlers.find((candidate) => candidate.keyId === algorithmId);
    if (!handler) {
      throw new MajikLicenseInputError(`${field} contains an unregistered signature algorithm`);
    }
    return handler.keyId;
  });
  return Object.freeze(resolved);
}
