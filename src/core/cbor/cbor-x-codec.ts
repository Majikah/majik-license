import { Encoder, Decoder } from "cbor-x";
import {
  MajikLicenseConfigurationError,
  MajikLicenseInputError,
  MajikLicenseLimitError,
} from "../errors/index.js";
import {
  resolveLicenseLimits,
  type LicenseLimits,
} from "../limits.js";
import type {
  CborValue,
  CborEncodeOptions,
  CborDecodeOptions,
  DeterministicCborCodec,
} from "./types.js";
import {
  assertDeterministicCbor,
  compareDeterministicTextKeys,
} from "./strict-preflight.js";

const encoderOptions = {
  useRecords: false,
  mapsAsObjects: false,
  useTag259ForMaps: false,
  structuredClone: false,
  pack: false,
  // cbor-x otherwise uses a fixed-width map length; the deterministic profile
  // requires the preferred shortest definite-length header.
  variableMapSize: true,
  alwaysUseFloat: false,
  copyBuffers: true,
  tagUint8Array: false,
} as const;

const decoderOptions = {
  useRecords: false,
  // Strict preflight bounds int64 values to JS safe integers.
  // Decode validated int64 values as numbers to preserve the public data model.
  int64AsNumber: true,
  mapsAsObjects: false,
  useTag259ForMaps: false,
  structuredClone: false,
  pack: false,
  copyBuffers: true,
  tagUint8Array: false,
} as const;

function effectiveLimits(configured: LicenseLimits, requested: LicenseLimits): LicenseLimits {
  const result: { -readonly [K in keyof LicenseLimits]?: LicenseLimits[K] } = {};
  for (const key of Object.keys(configured) as Array<keyof LicenseLimits>) {
    result[key] = Math.min(configured[key], requested[key]);
  }
  return resolveLicenseLimits(result);
}

function assertOptions(options: CborEncodeOptions | CborDecodeOptions): void {
  if (!options || options.profile !== "rfc8949-core-deterministic" ||
      options.allowTags !== false || options.allowIndefiniteLengths !== false ||
      options.mapKeys !== "text-only") {
    throw new MajikLicenseConfigurationError("MJKLIC requires the RFC 8949 core-deterministic CBOR profile");
  }
  if ("mapKeyOrder" in options && options.mapKeyOrder !== "bytewise-lexicographic") {
    throw new MajikLicenseConfigurationError("MJKLIC CBOR map keys must use bytewise lexicographic ordering");
  }
  if ("requireDeterministic" in options && options.requireDeterministic !== true) {
    throw new MajikLicenseConfigurationError("MJKLIC CBOR decoding must require deterministic input");
  }
  if ("rejectDuplicateMapKeys" in options && options.rejectDuplicateMapKeys !== true) {
    throw new MajikLicenseConfigurationError("MJKLIC CBOR decoding must reject duplicate map keys");
  }
  if ("rejectTrailingData" in options && options.rejectTrailingData !== true) {
    throw new MajikLicenseConfigurationError("MJKLIC CBOR decoding must reject trailing data");
  }
}

function assertWellFormedUnicode(value: string, field: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new MajikLicenseInputError(`${field} contains an unpaired UTF-16 surrogate`);
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new MajikLicenseInputError(`${field} contains an unpaired UTF-16 surrogate`);
    }
  }
}

function ownDataEntries(value: object, field: string): Array<[string, unknown]> {
  const prototype: object | null = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new MajikLicenseInputError(`${field} must be a plain object`);
  }
  const entries: Array<[string, unknown]> = [];
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string") {
      throw new MajikLicenseInputError(`${field} must not contain symbol keys`);
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !("value" in descriptor) ||
        descriptor.get || descriptor.set) {
      throw new MajikLicenseInputError(`${field} must contain enumerable own data properties only`);
    }
    entries.push([key, descriptor.value]);
  }
  return entries;
}

type CborEncoderValue =
  | null
  | boolean
  | number
  | bigint
  | string
  | Uint8Array
  | CborEncoderValue[]
  | Map<string, CborEncoderValue>;

function normalizeForEncoding(
  value: unknown,
  limits: LicenseLimits,
  path = "value",
  ancestors = new WeakSet<object>(),
  depth = 0,
  budget = { nodes: 0 },
): CborEncoderValue {
  if (depth > limits.maxNestingDepth) {
    throw new MajikLicenseLimitError(`${path} exceeds the maximum nesting depth`);
  }
  budget.nodes += 1;
  if (budget.nodes > limits.maxNodes) {
    throw new MajikLicenseLimitError("CBOR value exceeds the aggregate node limit");
  }

  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") {
    assertWellFormedUnicode(value, path);
    if (new TextEncoder().encode(value).byteLength > limits.maxMetadataStringBytes) {
      throw new MajikLicenseLimitError(`${path} exceeds the metadata string byte limit`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new MajikLicenseInputError(`${path} must be a finite safe integer; floating-point values are not supported`);
    }
    const normalized = Object.is(value, -0) ? 0 : value;
    // cbor-x encodes Number integers outside its 32-bit fast path as float64.
    // Convert those safe integers to BigInt so it emits native CBOR uint64/int64
    // items (without bignum tags); the decoder converts validated int64 back.
    return normalized > 0xffff_ffff || normalized < -0x1_0000_0000
      ? BigInt(normalized)
      : normalized;
  }
  if (typeof value !== "object" || value === null) {
    throw new MajikLicenseInputError(`${path} contains a value not supported by MJKLIC CBOR`);
  }
  if (ancestors.has(value)) {
    throw new MajikLicenseInputError(`${path} contains a circular reference`);
  }

  if (value instanceof Uint8Array) {
    if (value.byteLength > limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError(`${path} byte string exceeds the document-size limit`);
    }
    return Uint8Array.from(value);
  }

  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      if (Object.getPrototypeOf(value) !== Array.prototype) {
        throw new MajikLicenseInputError(`${path} must use the standard array prototype`);
      }
      for (const key of Reflect.ownKeys(value)) {
        if (key === "length") continue;
        if (typeof key !== "string" || !/^(0|[1-9][0-9]*)$/.test(key)) {
          throw new MajikLicenseInputError(`${path} must not contain custom or symbol array properties`);
        }
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        if (!descriptor || !descriptor.enumerable || !("value" in descriptor) || descriptor.get || descriptor.set) {
          throw new MajikLicenseInputError(`${path} must contain enumerable data entries only`);
        }
      }
      const result: CborEncoderValue[] = [];
      for (let index = 0; index < value.length; index += 1) {
        if (!Object.hasOwn(value, index)) {
          throw new MajikLicenseInputError(`${path} must not be a sparse array`);
        }
        result.push(normalizeForEncoding(value[index], limits, `${path}[${index}]`, ancestors, depth + 1, budget));
      }
      return result;
    }

    const entries: Array<[string, unknown]> = value instanceof Map
      ? Array.from(value.entries()).map(([key, item]) => {
          if (typeof key !== "string") {
            throw new MajikLicenseInputError(`${path} map keys must be strings`);
          }
          return [key, item];
        })
      : ownDataEntries(value, path);

    if (entries.length > limits.maxNodes) {
      throw new MajikLicenseLimitError(`${path} has too many map entries`);
    }
    entries.sort((left, right) => compareDeterministicTextKeys(left[0], right[0]));
    const result = new Map<string, CborEncoderValue>();
    for (const [key, item] of entries) {
      assertWellFormedUnicode(key, `${path} map key`);
      if (new TextEncoder().encode(key).byteLength > limits.maxMetadataStringBytes) {
        throw new MajikLicenseLimitError(`${path} map key exceeds the metadata string byte limit`);
      }
      if (result.has(key)) {
        throw new MajikLicenseInputError(`${path} contains a duplicate map key`);
      }
      if (key === "__proto__" || key === "prototype" || key === "constructor") {
        throw new MajikLicenseInputError(`${path} contains a prototype-sensitive map key`);
      }
      result.set(key, normalizeForEncoding(item, limits, `${path}.${key}`, ancestors, depth + 1, budget));
    }
    return result;
  } finally {
    ancestors.delete(value);
  }
}

function normalizeDecoded(
  value: unknown,
  limits: LicenseLimits,
  path = "value",
  depth = 0,
  budget = { nodes: 0 },
): CborValue {
  if (depth > limits.maxNestingDepth) {
    throw new MajikLicenseLimitError(`${path} exceeds the maximum nesting depth`);
  }
  budget.nodes += 1;
  if (budget.nodes > limits.maxNodes) {
    throw new MajikLicenseLimitError("Decoded CBOR value exceeds the aggregate node limit");
  }
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") {
    if (new TextEncoder().encode(value).byteLength > limits.maxMetadataStringBytes) {
      throw new MajikLicenseLimitError(`${path} exceeds the metadata string byte limit`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new MajikLicenseInputError(`${path} contains a non-safe-integer CBOR number`);
    }
    return value;
  }
  if (value instanceof Uint8Array) return Uint8Array.from(value);
  if (Array.isArray(value)) {
    return value.map((item: unknown, index: number) =>
      normalizeDecoded(item, limits, `${path}[${index}]`, depth + 1, budget));
  }
  if (value instanceof Map) {
    const result: Record<string, CborValue> = Object.create(null) as Record<string, CborValue>;
    for (const [key, item] of value.entries()) {
      if (typeof key !== "string") {
        throw new MajikLicenseInputError(`${path} map keys must be strings`);
      }
      if (Object.hasOwn(result, key)) {
        throw new MajikLicenseInputError(`${path} contains a duplicate map key`);
      }
      if (key === "__proto__" || key === "prototype" || key === "constructor") {
        throw new MajikLicenseInputError(`${path} contains a prototype-sensitive map key`);
      }
      result[key] = normalizeDecoded(item, limits, `${path}.${key}`, depth + 1, budget);
    }
    return result;
  }
  if (value !== null && typeof value === "object") {
    const entries = ownDataEntries(value, path);
    const result: Record<string, CborValue> = Object.create(null) as Record<string, CborValue>;
    for (const [key, item] of entries) {
      if (key === "__proto__" || key === "prototype" || key === "constructor") {
        throw new MajikLicenseInputError(`${path} contains a prototype-sensitive map key`);
      }
      result[key] = normalizeDecoded(item, limits, `${path}.${key}`, depth + 1, budget);
    }
    return result;
  }
  throw new MajikLicenseInputError(`${path} contains a decoded value not supported by MJKLIC CBOR`);
}

/**
 * cbor-x backed codec that enforces MJKLIC's stricter RFC 8949 profile.
 * cbor-x is used only for byte encoding/decoding; protocol validity is enforced
 * by the explicit preflight scanner and normalized-value checks.
 */
export class CborXDeterministicCodec implements DeterministicCborCodec {
  readonly #limits: LicenseLimits;
  readonly #encoder: Encoder;
  readonly #decoder: Decoder;

  /** Create the deterministic-CBOR codec with parser and document size limits. */
  constructor(limits: Partial<LicenseLimits> = {}) {
    this.#limits = resolveLicenseLimits(limits);
    this.#encoder = new Encoder(encoderOptions as never);
    this.#decoder = new Decoder(decoderOptions as never);
  }

  /** Normalize and encode a supported value, then validate the emitted deterministic-CBOR bytes. */
  encode(value: CborValue, options: CborEncodeOptions): Uint8Array {
    assertOptions(options);
    const normalized = normalizeForEncoding(value, this.#limits);
    let bytes: Uint8Array;
    try {
      bytes = this.#encoder.encode(normalized);
    } catch (error) {
      throw new MajikLicenseConfigurationError("cbor-x could not encode the normalized MJKLIC value", { cause: error });
    }
    if (!(bytes instanceof Uint8Array)) {
      throw new MajikLicenseConfigurationError("cbor-x encoder did not return Uint8Array");
    }
    if (bytes.byteLength === 0 || bytes.byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("CBOR encoded document size is outside the allowed range", {
        context: { byteLength: bytes.byteLength, maximum: this.#limits.maxDocumentBytes },
      });
    }
    // Validate the actual bytes emitted by cbor-x; never trust encoder defaults.
    assertDeterministicCbor(bytes, this.#limits);
    // cbor-x returns a Node Buffer in Node.js. Normalize to a plain Uint8Array
    // so callers receive the same byte-array contract in every runtime.
    return Uint8Array.from(bytes);
  }

  /** Validate and decode exactly one deterministic-CBOR item, enforcing duplicate-key, length, nesting, and node limits. */
  decode(bytes: Uint8Array, options: CborDecodeOptions): unknown {
    assertOptions(options);
    if (options.requireDeterministic !== true || options.rejectDuplicateMapKeys !== true ||
        options.rejectTrailingData !== true) {
      throw new MajikLicenseConfigurationError("MJKLIC requires strict deterministic CBOR decoding");
    }
    const limits = effectiveLimits(this.#limits, options.limits);
    assertDeterministicCbor(bytes, limits);
    try {
      const decoded: unknown = this.#decoder.decode(bytes);
      return normalizeDecoded(decoded, limits);
    } catch (error) {
      if (error instanceof MajikLicenseInputError || error instanceof MajikLicenseLimitError) throw error;
      throw new MajikLicenseInputError("cbor-x could not decode the validated CBOR item", { cause: error });
    }
  }
}
