import type { MajikSignatureEnvelopeV2Data } from "../../core/types/proofs.js";
import type { JsonObject } from "../../core/types/common.js";
import { DEFAULT_LICENSE_LIMITS } from "../../core/limits.js";
import { MajikLicenseInputError } from "../../core/errors/index.js";
import { cloneAndFreezeJsonObject } from "../../core/validation/guards.js";

function isMajikSignatureEnvelopeV2Data(
  value: JsonObject,
): value is MajikSignatureEnvelopeV2Data {
  return value.version === 2;
}

/** Validate, detach, and freeze an SDK-produced V2 envelope JSON value. */
export function toMajikSignatureEnvelopeV2Data(
  value: unknown,
  field = "Majik Signature V2 envelope",
): MajikSignatureEnvelopeV2Data {
  const normalized = cloneAndFreezeJsonObject(
    value,
    DEFAULT_LICENSE_LIMITS.maxNestingDepth,
    field,
    DEFAULT_LICENSE_LIMITS.maxMetadataStringBytes,
  );
  if (!isMajikSignatureEnvelopeV2Data(normalized)) {
    throw new MajikLicenseInputError(`${field} must identify envelope version 2`);
  }
  return normalized;
}

/** Validate, detach, and freeze an SDK-produced signature-record JSON value. */
export function toMajikSignatureRecordJsonObject(
  value: unknown,
  field = "Majik Signature V2 record",
): JsonObject {
  return cloneAndFreezeJsonObject(
    value,
    DEFAULT_LICENSE_LIMITS.maxNestingDepth,
    field,
    DEFAULT_LICENSE_LIMITS.maxMetadataStringBytes,
  );
}
