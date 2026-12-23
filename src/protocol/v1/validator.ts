import type { LicenseLimits } from "../../core/limits.js";
import type { LicensePayloadV1 } from "../../core/types/payload.js";
import type { MjklicDocumentV1 } from "../../core/types/document.js";
import { validateLicensePayloadV1 } from "../../core/validation/payload-validator.js";
import { validateLicenseDocumentV1 } from "../../core/validation/document-validator.js";

/** Validate and normalize an untrusted value as a MJKLIC V1 signed payload. */
export function validateV1Payload(input: unknown, limits?: Partial<LicenseLimits>): LicensePayloadV1 {
  return validateLicensePayloadV1(input, limits);
}

/** Validate and normalize an untrusted value as a complete MJKLIC V1 document. */
export function validateV1Document(input: unknown, limits?: Partial<LicenseLimits>): MjklicDocumentV1 {
  return validateLicenseDocumentV1(input, limits);
}
