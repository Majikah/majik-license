import type { LicenseLimits } from "../limits.js";

  /** Scalar value supported by the MJKLIC deterministic-CBOR profile. */
export type CborScalar = string | number | boolean | null | Uint8Array;
  /** Recursive value shape accepted by the deterministic-CBOR codec. */
export type CborValue =
  /** Scalar value supported by the MJKLIC deterministic-CBOR profile. */
  | CborScalar
  /** Recursive value shape accepted by the deterministic-CBOR codec. */
  | readonly CborValue[]
  /** Recursive value shape accepted by the deterministic-CBOR codec. */
  | ReadonlyMap<string, CborValue>
  /** Recursive value shape accepted by the deterministic-CBOR codec. */
  | { readonly [key: string]: CborValue };

  /** Required MJKLIC V1 encoding profile; tags, indefinite lengths, and non-text map keys are disabled. */
export interface CborEncodeOptions {
  readonly profile: "rfc8949-core-deterministic";
  readonly allowTags: false;
  readonly allowIndefiniteLengths: false;
  readonly mapKeys: "text-only";
  readonly mapKeyOrder: "bytewise-lexicographic";
}

  /** Required strict decode rules, including deterministic encoding, duplicate-key rejection, trailing-data rejection, and limits. */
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

  /** Required MJKLIC V1 encoding profile; tags, indefinite lengths, and non-text map keys are disabled. */
export const MJKLIC_V1_CBOR_OPTIONS: CborEncodeOptions = Object.freeze({
  profile: "rfc8949-core-deterministic",
  allowTags: false,
  allowIndefiniteLengths: false,
  mapKeys: "text-only",
  mapKeyOrder: "bytewise-lexicographic",
});

/**
 * Port for an RFC 8949 core-deterministic CBOR implementation.
 * The cbor-x-backed implementation is exported from core/cbor; independent external conformance vectors remain part of Phase 2 completion.
 * Encoder/decoder implementations MUST honor every option rather than silently
 * substituting a different canonical CBOR profile.
 */
export interface DeterministicCborCodec {
  /** Recursive value shape accepted by the deterministic-CBOR codec. */
  encode(value: CborValue, options: CborEncodeOptions): Uint8Array;
  /** Required strict decode rules, including deterministic encoding, duplicate-key rejection, trailing-data rejection, and limits. */
  decode(bytes: Uint8Array, options: CborDecodeOptions): unknown;
}
