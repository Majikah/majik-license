import { MajikLicenseConfigurationError, MajikLicenseLimitError } from "../../core/errors/index.js";
import { resolveLicenseLimits, type LicenseLimits } from "../../core/limits.js";
import { MJKLIC_V1_CBOR_OPTIONS, type DeterministicCborCodec } from "../../core/cbor/types.js";
import { validateLicensePayloadV1 } from "../../core/validation/payload-validator.js";
import type { LicensePayloadV1 } from "../../core/types/payload.js";
import { v1PayloadToCborWire } from "./payload-wire.js";

/** Canonical signed-payload encoding port. */
export interface V1PayloadCanonicalizer {
  encode(payload: LicensePayloadV1): Uint8Array;
}

/**
 * Phase 2 V1 canonicalizer: validates claims, maps only schema-defined public
 * key bytes to byte strings, and uses deterministic CBOR for signed bytes.
 */
export class DeterministicCborV1PayloadCanonicalizer implements V1PayloadCanonicalizer {
  readonly #cbor: DeterministicCborCodec;
  readonly #limits: LicenseLimits;

  constructor(cbor: DeterministicCborCodec, limits: Partial<LicenseLimits> = {}) {
    if (!cbor || typeof cbor.encode !== "function") {
      throw new MajikLicenseConfigurationError("V1 canonicalizer requires a deterministic-CBOR codec");
    }
    this.#cbor = cbor;
    this.#limits = resolveLicenseLimits(limits);
    Object.freeze(this);
  }

  encode(payload: LicensePayloadV1): Uint8Array {
    const validated = validateLicensePayloadV1(payload, this.#limits);
    const bytes = this.#cbor.encode(v1PayloadToCborWire(validated), MJKLIC_V1_CBOR_OPTIONS);
    if (!(bytes instanceof Uint8Array)) {
      throw new MajikLicenseConfigurationError("Deterministic CBOR codec must return Uint8Array");
    }
    if (bytes.byteLength === 0 || bytes.byteLength > this.#limits.maxPayloadBytes) {
      throw new MajikLicenseLimitError("Canonical V1 payload exceeds the configured payload-size limit", {
        context: { byteLength: bytes.byteLength, maximum: this.#limits.maxPayloadBytes },
      });
    }
    return bytes.slice();
  }
}

export const MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN = "MJKLIC:LICENSE-PAYLOAD:V1\0";
export const MJKLIC_V1_ACCEPTANCE_DOMAIN = "MJKLIC:RECIPIENT-ACCEPTANCE:V1\0";
export const MJKLIC_V1_FINALIZATION_DOMAIN = "MJKLIC:FINALIZATION:V1\0";

export const MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN = "MJKLIC:ACTIVATION-RECEIPT:V1\0";

export const MJKLIC_V1_SUBJECT_SESSION_DOMAIN = "MJKLIC:SUBJECT-SESSION:V1\0";

export const MJKLIC_V1_DEVICE_SESSION_DOMAIN = "MJKLIC:DEVICE-SESSION:V1\0";

export const MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN = "MJKLIC:SUBJECT-ENROLLMENT:V1\0";

export const MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN = "MJKLIC:ACTIVATION-ENROLLMENT:V1\0";
