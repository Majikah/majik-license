import type { LicensePayloadV1 } from "../../core/types/payload.js";

/** Canonical signed-payload encoding port; concrete deterministic CBOR lands in Phase 2. */
export interface V1PayloadCanonicalizer {
  encode(payload: LicensePayloadV1): Uint8Array;
}

export const MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN = "MJKLIC:LICENSE-PAYLOAD:V1\0";
export const MJKLIC_V1_ACCEPTANCE_DOMAIN = "MJKLIC:RECIPIENT-ACCEPTANCE:V1\0";
export const MJKLIC_V1_FINALIZATION_DOMAIN = "MJKLIC:FINALIZATION:V1\0";
