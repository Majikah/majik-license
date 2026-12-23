import type { LicensePayloadV1 } from "../../core/types/payload.js";
import { validateLicensePayloadV1 } from "../../core/validation/payload-validator.js";
import type { LicenseLimits } from "../../core/limits.js";

/** Validate and normalize untrusted input as a MJKLIC V1 signed payload. */
export function createV1Payload(input: unknown, limits?: Partial<LicenseLimits>): LicensePayloadV1 {
  return validateLicensePayloadV1(input, limits);
}
