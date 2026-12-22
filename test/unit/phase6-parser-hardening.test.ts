import { describe, expect, it } from "vitest";
import { CborXDeterministicCodec, MJKLIC_V1_CBOR_OPTIONS } from "../../src/core/cbor/index.js";
import type { CborValue } from "../../src/core/cbor/types.js";
import { DEFAULT_LICENSE_LIMITS } from "../../src/core/limits.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import type { JsonValue } from "../../src/core/types/common.js";

const cborOptions = {
  limits: DEFAULT_LICENSE_LIMITS,
  profile: "rfc8949-core-deterministic",
  requireDeterministic: true,
  allowTags: false,
  allowIndefiniteLengths: false,
  mapKeys: "text-only",
  rejectDuplicateMapKeys: true,
  rejectTrailingData: true,
} as const;

const jsonOptions = {
  limits: DEFAULT_LICENSE_LIMITS,
  rejectDuplicateObjectKeys: true,
  rejectPrototypeSensitiveKeys: true,
} as const;

type InterchangeValue =
  | null
  | boolean
  | number
  | string
  | InterchangeValue[]
  | { [key: string]: InterchangeValue };

function seededRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) / 0x1_0000_0000;
  };
}

function makeInterchangeValue(
  random: () => number,
  depth = 0,
): InterchangeValue {
  const choice = depth >= 4 ? Math.floor(random() * 4) : Math.floor(random() * 6);
  if (choice === 0) return null;
  if (choice === 1) return random() >= 0.5;
  if (choice === 2) return Math.floor((random() - 0.5) * 2_000_000);
  if (choice === 3) {
    const alphabet = ["a", "Z", "0", "-", "_", "é", "中"];
    const length = Math.floor(random() * 12);
    let value = "";
    for (let index = 0; index < length; index += 1) {
      value += alphabet[Math.floor(random() * alphabet.length)]!;
    }
    return value;
  }
  if (choice === 4) {
    const length = Math.floor(random() * 5);
    return Array.from({ length }, () => makeInterchangeValue(random, depth + 1));
  }
  const result: Record<string, InterchangeValue> = {};
  const length = Math.floor(random() * 5);
  for (let index = 0; index < length; index += 1) {
    result[`field_${index}`] = makeInterchangeValue(random, depth + 1);
  }
  return result;
}

function isJsonValue(value: unknown, depth = 0): value is JsonValue {
  if (depth > 8) return false;
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isSafeInteger(value);
  if (Array.isArray(value)) return value.every((item) => isJsonValue(item, depth + 1));
  if (typeof value !== "object") return false;
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return false;
  return Object.values(value).every((item) => isJsonValue(item, depth + 1));
}

function isCborValue(value: unknown, depth = 0): value is CborValue {
  if (depth > 8) return false;
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    value instanceof Uint8Array
  ) return true;
  if (typeof value === "number") return Number.isSafeInteger(value);
  if (Array.isArray(value)) return value.every((item) => isCborValue(item, depth + 1));
  if (value instanceof Map) {
    return [...value.entries()].every(([key, item]) =>
      typeof key === "string" && isCborValue(item, depth + 1));
  }
  if (typeof value !== "object") return false;
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return false;
  return Object.values(value).every((item) => isCborValue(item, depth + 1));
}

function flipByte(source: Uint8Array, offset: number, bit: number): Uint8Array {
  const changed = source.slice();
  changed[offset] = changed[offset]! ^ (1 << bit);
  return changed;
}

function assertCborMutationIsRejectedOrCanonical(
  bytes: Uint8Array,
  codec: CborXDeterministicCodec,
): void {
  let decoded: unknown;
  try {
    decoded = codec.decode(bytes, cborOptions);
  } catch (error) {
    expect(error).toBeInstanceOf(Error);
    return;
  }

  expect(isCborValue(decoded)).toBe(true);
  if (!isCborValue(decoded)) throw new Error("Accepted CBOR value did not match the MJKLIC data model");
  const encoded = codec.encode(decoded, MJKLIC_V1_CBOR_OPTIONS);
  expect(Array.from(encoded)).toEqual(Array.from(bytes));
}

function assertJsonMutationIsRejectedOrRoundTrips(
  text: string,
  codec: StrictJsonCodecV1,
): void {
  let decoded: unknown;
  try {
    decoded = codec.decode(text, jsonOptions);
  } catch (error) {
    expect(error).toBeInstanceOf(Error);
    return;
  }

  expect(isJsonValue(decoded)).toBe(true);
  if (!isJsonValue(decoded)) throw new Error("Accepted JSON value did not match the MJKLIC data model");
  const normalized = codec.encode(decoded);
  const restored = codec.decode(normalized, jsonOptions);
  expect(restored).toEqual(decoded);
}

describe("Phase 6 deterministic parser hardening corpus", () => {
  it("differentially round-trips a seeded JSON/CBOR value corpus", () => {
    const random = seededRandom(0x6d6a6b6c);
    const json = new StrictJsonCodecV1();
    const cbor = new CborXDeterministicCodec();

    for (let sample = 0; sample < 128; sample += 1) {
      const value = makeInterchangeValue(random);
      const jsonText = json.encode(value);
      const jsonValue = json.decode(jsonText, jsonOptions);
      expect(isJsonValue(jsonValue), `JSON sample ${sample}`).toBe(true);
      if (!isJsonValue(jsonValue)) throw new Error(`JSON sample ${sample} did not preserve the JSON data model`);

      const cborBytes = cbor.encode(value, MJKLIC_V1_CBOR_OPTIONS);
      const cborValue = cbor.decode(cborBytes, cborOptions);
      expect(isCborValue(cborValue), `CBOR sample ${sample}`).toBe(true);
      expect(isJsonValue(cborValue), `JSON-compatible CBOR sample ${sample}`).toBe(true);
      if (!isJsonValue(cborValue)) throw new Error(`CBOR sample ${sample} did not preserve the JSON data model`);
      expect(cborValue, `JSON/CBOR value sample ${sample}`).toEqual(jsonValue);

      const reencodedJson = json.encode(cborValue);
      expect(json.decode(reencodedJson, jsonOptions)).toEqual(jsonValue);
      expect(Array.from(cbor.encode(jsonValue, MJKLIC_V1_CBOR_OPTIONS)))
        .toEqual(Array.from(cborBytes));
    }
  });

  it("mutates deterministic CBOR samples and accepts only canonical, re-encodable results", () => {
    const random = seededRandom(0x8949_2026);
    const codec = new CborXDeterministicCodec();

    for (let sample = 0; sample < 48; sample += 1) {
      const value = makeInterchangeValue(random);
      const encoded = codec.encode(value, MJKLIC_V1_CBOR_OPTIONS);
      const offsets = new Set<number>([
        0,
        Math.floor(encoded.byteLength / 2),
        encoded.byteLength - 1,
      ]);
      for (const offset of offsets) {
        if (offset < 0 || offset >= encoded.byteLength) continue;
        const bit = Math.floor(random() * 8);
        assertCborMutationIsRejectedOrCanonical(flipByte(encoded, offset, bit), codec);
      }
    }
  });

  it("mutates strict JSON samples and requires accepted values to survive normalized re-encoding", () => {
    const random = seededRandom(0x4a534f4e);
    const codec = new StrictJsonCodecV1();
    const alphabet = ["{", "}", "[", "]", ":", ",", '"' , " ", "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "t", "r", "u", "e", "f", "a", "l", "s", "n", "\\", "/"];

    for (let sample = 0; sample < 96; sample += 1) {
      const encoded = codec.encode(makeInterchangeValue(random));
      if (encoded.length === 0) continue;
      const offset = Math.floor(random() * encoded.length);
      const replacement = alphabet[Math.floor(random() * alphabet.length)]!;
      const mutated = encoded.slice(0, offset) + replacement + encoded.slice(offset + 1);
      assertJsonMutationIsRejectedOrRoundTrips(mutated, codec);
    }
  });

  it("accepts exact resource ceilings and rejects the first byte, string, depth, or node overrun", () => {
    const unrestrictedCbor = new CborXDeterministicCodec();
    const byteLimitedCbor = new CborXDeterministicCodec({ maxDocumentBytes: 64 });
    const exactByteString = unrestrictedCbor.encode(new Uint8Array(62), MJKLIC_V1_CBOR_OPTIONS);
    expect(exactByteString.byteLength).toBe(64);
    expect(byteLimitedCbor.decode(exactByteString, {
      ...cborOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxDocumentBytes: 64 },
    })).toBeInstanceOf(Uint8Array);
    expect(() => byteLimitedCbor.decode(new Uint8Array(65), {
      ...cborOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxDocumentBytes: 64 },
    })).toThrow(/size limit/i);

    const stringLimitedCbor = new CborXDeterministicCodec({ maxMetadataStringBytes: 4 });
    expect(stringLimitedCbor.decode(unrestrictedCbor.encode("four", MJKLIC_V1_CBOR_OPTIONS), {
      ...cborOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxMetadataStringBytes: 4 },
    })).toBe("four");
    expect(() => stringLimitedCbor.decode(unrestrictedCbor.encode("fives", MJKLIC_V1_CBOR_OPTIONS), {
      ...cborOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxMetadataStringBytes: 4 },
    })).toThrow(/string limit/i);

    const depthLimitedCbor = new CborXDeterministicCodec({ maxNestingDepth: 2 });
    expect(depthLimitedCbor.decode(unrestrictedCbor.encode([[0]], MJKLIC_V1_CBOR_OPTIONS), {
      ...cborOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNestingDepth: 2 },
    })).toEqual([[0]]);
    expect(() => depthLimitedCbor.decode(unrestrictedCbor.encode([[[0]]], MJKLIC_V1_CBOR_OPTIONS), {
      ...cborOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNestingDepth: 2 },
    })).toThrow(/nesting/i);

    const nodeLimitedCbor = new CborXDeterministicCodec({ maxNodes: 3 });
    expect(nodeLimitedCbor.decode(unrestrictedCbor.encode([0, 1], MJKLIC_V1_CBOR_OPTIONS), {
      ...cborOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNodes: 3 },
    })).toEqual([0, 1]);
    expect(() => nodeLimitedCbor.decode(unrestrictedCbor.encode([0, 1, 2], MJKLIC_V1_CBOR_OPTIONS), {
      ...cborOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNodes: 3 },
    })).toThrow(/node limit/i);

    const byteLimitedJson = new StrictJsonCodecV1({ maxDocumentBytes: 1 });
    expect(byteLimitedJson.decode("0", {
      ...jsonOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxDocumentBytes: 1 },
    })).toBe(0);
    expect(() => byteLimitedJson.decode("10", {
      ...jsonOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxDocumentBytes: 1 },
    })).toThrow(/document-size/i);

    const stringLimitedJson = new StrictJsonCodecV1({ maxMetadataStringBytes: 4 });
    expect(stringLimitedJson.decode('"four"', {
      ...jsonOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxMetadataStringBytes: 4 },
    })).toBe("four");
    expect(() => stringLimitedJson.decode('"fives"', {
      ...jsonOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxMetadataStringBytes: 4 },
    })).toThrow(/string byte limit/i);

    const depthLimitedJson = new StrictJsonCodecV1({ maxNestingDepth: 1 });
    expect(depthLimitedJson.decode('{"a":0}', {
      ...jsonOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNestingDepth: 1 },
    })).toEqual({ a: 0 });
    expect(() => depthLimitedJson.decode('{"a":{"b":0}}', {
      ...jsonOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNestingDepth: 1 },
    })).toThrow(/nesting-depth/i);

    const nodeLimitedJson = new StrictJsonCodecV1({ maxNodes: 3 });
    expect(nodeLimitedJson.decode('{"a":0}', {
      ...jsonOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNodes: 3 },
    })).toEqual({ a: 0 });
    expect(() => nodeLimitedJson.decode('{"a":0,"b":1}', {
      ...jsonOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNodes: 3 },
    })).toThrow(/aggregate node/i);
  });

  it("bounds parser fuzz inputs to a deterministic small corpus", () => {
    const random = seededRandom(0x2026_0630);
    const cbor = new CborXDeterministicCodec();
    const json = new StrictJsonCodecV1();

    for (let sample = 0; sample < 128; sample += 1) {
      const length = Math.floor(random() * 96);
      const bytes = Uint8Array.from({ length }, () => Math.floor(random() * 256));
      assertCborMutationIsRejectedOrCanonical(bytes, cbor);

      let text = "";
      for (const byte of bytes) text += String.fromCharCode(byte);
      assertJsonMutationIsRejectedOrRoundTrips(text, json);
    }
  });
});
