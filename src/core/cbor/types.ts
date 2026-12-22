import type { LicenseLimits } from "../limits.js";

export type CborScalar = string | number | boolean | null | Uint8Array;
export type CborValue =
  | CborScalar
  | readonly CborValue[]
  | ReadonlyMap<string, CborValue>
  | { readonly [key: string]: CborValue };

export interface CborEncodeOptions {
  readonly profile: "rfc8949-core-deterministic";
  readonly allowTags: false;
  readonly allowIndefiniteLengths: false;
  readonly mapKeys: "text-only";
  readonly mapKeyOrder: "bytewise-lexicographic";
}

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
  encode(value: CborValue, options: CborEncodeOptions): Uint8Array;
  decode(bytes: Uint8Array, options: CborDecodeOptions): unknown;
}
