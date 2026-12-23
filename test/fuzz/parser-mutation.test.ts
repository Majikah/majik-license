import { describe, expect, it } from "vitest";
import {
  CborXDeterministicCodec,
  MJKLIC_V1_CBOR_OPTIONS,
} from "../../src/core/cbor/index.js";
import type { CborValue } from "../../src/core/cbor/types.js";
import { DEFAULT_LICENSE_LIMITS } from "../../src/core/limits.js";
import type { JsonValue } from "../../src/core/types/common.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";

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

function createRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) / 0x1_0000_0000;
  };
}

function isCborValue(value: unknown, depth = 0): value is CborValue {
  if (depth > 16) return false;
  if (value === null || typeof value === "string" || typeof value === "boolean" ||
      value instanceof Uint8Array) return true;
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

function isJsonValue(value: unknown, depth = 0): value is JsonValue {
  if (depth > 16) return false;
  if (value === null || typeof value === "string" || typeof value === "boolean") return true;
  if (typeof value === "number") return Number.isSafeInteger(value);
  if (Array.isArray(value)) return value.every((item) => isJsonValue(item, depth + 1));
  if (typeof value !== "object") return false;
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return false;
  return Object.values(value).every((item) => isJsonValue(item, depth + 1));
}

function mutateBytes(source: Uint8Array, random: () => number): Uint8Array {
  const operation = Math.floor(random() * 4);
  const offset = source.length === 0 ? 0 : Math.floor(random() * source.length);
  if (operation === 0 && source.length > 0) {
    const result = source.slice();
    result[offset] = result[offset]! ^ (1 << Math.floor(random() * 8));
    return result;
  }
  if (operation === 1 && source.length > 0) {
    const result = source.slice();
    result[offset] = Math.floor(random() * 256);
    return result;
  }
  if (operation === 2 && source.length < 512) {
    const result = new Uint8Array(source.length + 1);
    result.set(source.slice(0, offset));
    result[offset] = Math.floor(random() * 256);
    result.set(source.slice(offset), offset + 1);
    return result;
  }
  if (source.length > 1) {
    return new Uint8Array([...source.slice(0, offset), ...source.slice(offset + 1)]);
  }
  return new Uint8Array();
}

function mutateText(source: string, random: () => number): string {
  const replacements = [
    "{", "}", "[", "]", ":", ",", '"', " ", "0", "1", "2",
    "t", "r", "u", "e", "f", "a", "l", "s", "n",
  ];
  const operation = Math.floor(random() * 3);
  const offset = source.length === 0 ? 0 : Math.floor(random() * source.length);
  const replacement = replacements[Math.floor(random() * replacements.length)]!;
  if (operation === 0) return source.slice(0, offset) + replacement + source.slice(offset + 1);
  if (operation === 1 && source.length < 512) return source.slice(0, offset) + replacement + source.slice(offset);
  if (source.length > 0) return source.slice(0, offset) + source.slice(offset + 1);
  return replacement;
}

function assertSafeCborDecode(bytes: Uint8Array, codec: CborXDeterministicCodec): void {
  let decoded: unknown;
  try {
    decoded = codec.decode(bytes, cborOptions);
  } catch (error) {
    expect(error).toBeInstanceOf(Error);
    return;
  }
  if (!isCborValue(decoded)) {
    throw new Error("Accepted CBOR mutation did not match the MJKLIC CBOR data model");
  }
  const encoded = codec.encode(decoded, MJKLIC_V1_CBOR_OPTIONS);
  expect(Array.from(encoded)).toEqual(Array.from(bytes));
}

function assertSafeJsonDecode(text: string, codec: StrictJsonCodecV1): void {
  let decoded: unknown;
  try {
    decoded = codec.decode(text, jsonOptions);
  } catch (error) {
    expect(error).toBeInstanceOf(Error);
    return;
  }
  if (!isJsonValue(decoded)) {
    throw new Error("Accepted JSON mutation did not match the JSON data model");
  }
  const encoded = codec.encode(decoded);
  expect(codec.decode(encoded, jsonOptions)).toEqual(decoded);
}

describe("seeded parser mutation harness", () => {
  it("rejects malformed CBOR safely and only accepts byte-identical canonical mutations", () => {
    const random = createRandom(0x4d4a4b4c);
    const codec = new CborXDeterministicCodec();
    const seeds: CborValue[] = [
      { format: "MJKLIC", protocolVersion: 1, payload: { licenseId: "seed-1" } },
      ["MJKLIC", 1, true, null, -1, 0, "text"],
      new Uint8Array([0, 1, 2, 127, 255]),
      new Map<string, CborValue>([["alpha", 1], ["beta", "two"]]),
    ];

    for (const seed of seeds) {
      const encoded = codec.encode(seed, MJKLIC_V1_CBOR_OPTIONS);
      for (let sample = 0; sample < 96; sample += 1) {
        assertSafeCborDecode(mutateBytes(encoded, random), codec);
      }
    }

    for (let sample = 0; sample < 128; sample += 1) {
      const randomBytes = Uint8Array.from(
        { length: Math.floor(random() * 96) },
        () => Math.floor(random() * 256),
      );
      assertSafeCborDecode(randomBytes, codec);
    }
  });

  it("rejects malformed JSON safely and requires every accepted mutation to normalize and round-trip", () => {
    const random = createRandom(0x4a534f4e);
    const codec = new StrictJsonCodecV1();
    const seeds: JsonValue[] = [
      { format: "MJKLIC", protocolVersion: 1, payload: { licenseId: "seed-1" } },
      ["MJKLIC", 1, true, null, -1, 0, "text"],
      { unicode: "é中", quote: 'quoted " text' },
      42,
    ];

    for (const seed of seeds) {
      const encoded = codec.encode(seed);
      for (let sample = 0; sample < 96; sample += 1) {
        assertSafeJsonDecode(mutateText(encoded, random), codec);
      }
    }

    const alphabet = "{}[]:,\" 0123456789truefalsn";
    for (let sample = 0; sample < 128; sample += 1) {
      let randomText = "";
      const size = Math.floor(random() * 96);
      for (let index = 0; index < size; index += 1) {
        randomText += alphabet[Math.floor(random() * alphabet.length)]!;
      }
      assertSafeJsonDecode(randomText, codec);
    }
  });
});
