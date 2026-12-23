import type { LicenseLimits } from "../limits.js";

/** Scalar value supported by the MJKLIC deterministic-CBOR profile. */
export type CborScalar = string | number | boolean | null | Uint8Array;

/** Recursive value shape accepted by the deterministic-CBOR codec. */
export type CborValue =
  | CborScalar
  | readonly CborValue[]
  | ReadonlyMap<string, CborValue>
  | { readonly [key: string]: CborValue };

/** Required MJKLIC V1 encoding profile, including deterministic map ordering and disabled tags/indefinite lengths. */
export interface CborEncodeOptions {
  readonly profile: "rfc8949-core-deterministic";
  readonly allowTags: false;
  readonly allowIndefiniteLengths: false;
  readonly mapKeys: "text-only";
  readonly mapKeyOrder: "bytewise-lexicographic";
}

/** Required strict decode profile, including duplicate-key and trailing-data rejection with explicit limits. */
export interface CborDecodeOptions {
  readonly limits: LicenseLimits;
  readonly profile: "rfc8949-core-deterministic";
  readonly requireDeterministic: true;
  readonly allowTags: false;
  readonly allowIndefiniteLengths: false;
  readonly mapKeys: "text-only";
  readonly rejectDuplicateMapKeys: true;
  readonly rejectTrailingData: true;
}

/** Canonical MJKLIC V1 encoder options shared by document and statement serialization. */
export const MJKLIC_V1_CBOR_OPTIONS: CborEncodeOptions = Object.freeze({
  profile: "rfc8949-core-deterministic",
  allowTags: false,
  allowIndefiniteLengths: false,
  mapKeys: "text-only",
  mapKeyOrder: "bytewise-lexicographic",
});

/**
 * Port for an RFC 8949 core-deterministic CBOR implementation.
 * The cbor-x-backed implementation is exported from core/cbor.
 * Independent conformance vectors should be used when validating alternate codecs.
 * Encoder/decoder implementations MUST honor every option rather than silently
 * substituting a different canonical CBOR profile.
 */
export interface DeterministicCborCodec {
  /** Encode a validated MJKLIC value using the exact RFC 8949 core-deterministic profile. */
  encode(value: CborValue, options: CborEncodeOptions): Uint8Array;
  /** Decode one strict deterministic-CBOR item and reject malformed, duplicate-key, trailing, or oversized input. */
  decode(bytes: Uint8Array, options: CborDecodeOptions): unknown;
}
