import type { LicenseLimits } from "../limits.js";

export type CborScalar = string | number | boolean | null | Uint8Array;
export type CborValue =
  | CborScalar
  | readonly CborValue[]
  | ReadonlyMap<CborValue, CborValue>
  | { readonly [key: string]: CborValue };

export interface CborDecodeOptions {
  readonly limits: LicenseLimits;
  /** Implementations must reject non-deterministic encodings and trailing data. */
  readonly requireDeterministic: true;
  readonly allowTags: false;
  readonly allowIndefiniteLengths: false;
}

/**
 * Port for an RFC 8949 core-deterministic CBOR implementation.
 * Phase 2 supplies the concrete cbor-x-backed codec and conformance vectors.
 */
export interface DeterministicCborCodec {
  encode(value: CborValue): Uint8Array;
  decode(bytes: Uint8Array, options: CborDecodeOptions): unknown;
}
