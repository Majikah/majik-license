import { MajikLicenseDraft } from "../model/majik-license-draft.js";
import { MajikLicense as MajikLicenseDocumentV1 } from "../model/majik-license.js";
import type { LicenseLimits } from "../limits.js";
import type { LicensePayloadV1 } from "../types/payload.js";
import type { LicenseDocumentCodecs } from "../../factory/types.js";
import { validateLicensePayloadV1 } from "../validation/payload-validator.js";

/** Build a validated, immutable V1 payload from untrusted input. */
export function buildLicensePayloadV1(
  input: unknown,
  limits: Partial<LicenseLimits> = {},
): LicensePayloadV1 {
  return validateLicensePayloadV1(input, limits);
}

/** Construct a validated unsigned draft. A draft is not an issued license. */
export function createLicenseDraft(
  input: unknown,
  limits: Partial<LicenseLimits> = {},
): MajikLicenseDraft {
  return MajikLicenseDraft.create(input, limits);
}

/** Construct an immutable V1 document model after structural validation. */
export function createLicenseDocumentV1(
  input: unknown,
  codecs: LicenseDocumentCodecs,
  limits: Partial<LicenseLimits> = {},
): MajikLicenseDocumentV1 {
  return MajikLicenseDocumentV1.fromDocument(input, codecs, limits);
}
