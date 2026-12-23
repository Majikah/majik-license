import type { LicenseLimits } from "../limits.js";
import type { DeterministicCborCodec } from "../cbor/types.js";

/** Required strict decoder policy for secondary JSON interchange. */
export interface StrictJsonDecodeOptions {
  readonly limits: LicenseLimits;
  readonly rejectDuplicateObjectKeys: true;
  readonly rejectPrototypeSensitiveKeys: true;
}

/** Strict JSON is secondary interchange/debug representation, not the signed binary form. */
export interface StrictJsonCodec {
  /** Decode strict JSON text and reject duplicate keys, unsafe keys, and input outside the configured bounds. */
  decode(text: string, options: StrictJsonDecodeOptions): unknown;
  /** Encode a supported JSON value for inspection or interchange; this is not the signed binary representation. */
  encode(value: unknown): string;
}

/** Codec dependencies shared by V1 document models, factories and developer utilities. */
export interface LicenseDocumentCodecs {
  readonly cbor: DeterministicCborCodec;
  readonly json: StrictJsonCodec;
}
