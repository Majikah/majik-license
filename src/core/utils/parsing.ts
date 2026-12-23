import type { LicenseLimits } from "../limits.js";
import type { LicensePayloadV1 } from "../types/payload.js";
import type { MjklicDocumentV1 } from "../types/document.js";
import { validateLicensePayloadV1 } from "../validation/payload-validator.js";
import { validateLicenseDocumentV1 } from "../validation/document-validator.js";
import { MajikLicense as MajikLicenseDocumentV1 } from "../model/majik-license.js";

/** Parse and normalize a V1 payload without constructing a signed document. */
export function parseLicensePayloadV1(
  input: unknown,
  limits: Partial<LicenseLimits> = {},
): LicensePayloadV1 {
  return validateLicensePayloadV1(input, limits);
}

/** Parse and normalize a V1 document. This performs structural validation only. */
export function parseLicenseDocumentV1(
  input: unknown,
  limits: Partial<LicenseLimits> = {},
): MjklicDocumentV1 {
  const source = input instanceof MajikLicenseDocumentV1 ? input.toJSON() : input;
  return validateLicenseDocumentV1(source, limits);
}
