import { describe, expect, it } from "vitest";
import {
  CborXDeterministicCodec,
  MJKLIC_V1_CBOR_OPTIONS,
} from "../../src/core/cbor/index.js";
import { DEFAULT_LICENSE_LIMITS } from "../../src/core/limits.js";

const codec = new CborXDeterministicCodec();
const decodeOptions = {
  limits: DEFAULT_LICENSE_LIMITS,
  profile: "rfc8949-core-deterministic",
  requireDeterministic: true,
  allowTags: false,
  allowIndefiniteLengths: false,
  mapKeys: "text-only",
  rejectDuplicateMapKeys: true,
  rejectTrailingData: true,
} as const;

describe("CborXDeterministicCodec", () => {
  it("round-trips the MJKLIC CBOR data model, including public byte strings", () => {
    const input = {
      format: "MJKLIC",
      protocolVersion: 1,
      enabled: true,
      nothing: null,
      publicKey: new Uint8Array([0, 1, 2, 127, 255]),
      subjects: [{ subjectId: "subject-001", keys: ["classic:ed25519", "pq:ml-dsa-87"] }],
    };
    const bytes = codec.encode(input, MJKLIC_V1_CBOR_OPTIONS);
    const restored = codec.decode(bytes, decodeOptions) as typeof input;

    expect(restored).toEqual(input);
    expect(restored.publicKey).toBeInstanceOf(Uint8Array);
  });

  it("produces byte-identical output independent of JavaScript object insertion order", () => {
    const left = { z: 1, aa: 2, a: 3, nested: { y: 4, x: 5 } };
    const right = { nested: { x: 5, y: 4 }, a: 3, aa: 2, z: 1 };

    expect(codec.encode(left, MJKLIC_V1_CBOR_OPTIONS))
      .toEqual(codec.encode(right, MJKLIC_V1_CBOR_OPTIONS));
  });

  it("uses text-only map keys and preferred bytewise key ordering", () => {
    const bytes = codec.encode({ z: 1, aa: 2, a: 3 }, MJKLIC_V1_CBOR_OPTIONS);
    expect(Array.from(bytes)).toEqual([
      0xa3,
      0x61, 0x61, 0x03,
      0x61, 0x7a, 0x01,
      0x62, 0x61, 0x61, 0x02,
    ]);
  });

  it("matches independent RFC 8949 core-deterministic encoding vectors", () => {
    // Integer, byte-string, text-string and array examples use the preferred
    // encodings defined by RFC 8949; map order follows its §4.2.1 bytewise rule.
    const vectors: Array<[number, number[]]> = [
      [0, [0x00]],
      [1, [0x01]],
      [10, [0x0a]],
      [23, [0x17]],
      [24, [0x18, 0x18]],
      [25, [0x18, 0x19]],
      [100, [0x18, 0x64]],
      [1000, [0x19, 0x03, 0xe8]],
      [-1, [0x20]],
      [-10, [0x29]],
      [-24, [0x37]],
      [-25, [0x38, 0x18]],
      [-1000, [0x39, 0x03, 0xe7]],
    ];

    for (const [value, expected] of vectors) {
      const encoded = codec.encode(value, MJKLIC_V1_CBOR_OPTIONS);
      expect(Array.from(encoded)).toEqual(expected);
      expect(codec.decode(new Uint8Array(expected), decodeOptions)).toBe(value);
    }

    expect(Array.from(codec.encode(new Uint8Array([1, 2, 3]), MJKLIC_V1_CBOR_OPTIONS)))
      .toEqual([0x43, 0x01, 0x02, 0x03]);
    expect(Array.from(codec.encode("IETF", MJKLIC_V1_CBOR_OPTIONS)))
      .toEqual([0x64, 0x49, 0x45, 0x54, 0x46]);
    expect(Array.from(codec.encode([1, 2, 3], MJKLIC_V1_CBOR_OPTIONS)))
      .toEqual([0x83, 0x01, 0x02, 0x03]);

    const orderedMap = new Map<string, number>([["aa", 2], ["z", 1]]);
    expect(Array.from(codec.encode(orderedMap, MJKLIC_V1_CBOR_OPTIONS)))
      .toEqual([0xa2, 0x61, 0x7a, 0x01, 0x62, 0x61, 0x61, 0x02]);
  });

  it("rejects duplicate keys before cbor-x can collapse them", () => {
    const duplicate = new Uint8Array([
      0xa2,
      0x61, 0x61, 0x01,
      0x61, 0x61, 0x02,
    ]);
    expect(() => codec.decode(duplicate, decodeOptions)).toThrow(/duplicate/i);
  });

  it.each([
    ["indefinite-length array", [0x9f, 0xff]],
    ["indefinite-length byte string", [0x5f, 0xff]],
    ["indefinite-length text string", [0x7f, 0xff]],
    ["CBOR tag", [0xc0, 0x00]],
    ["floating-point value", [0xfa, 0x3f, 0x80, 0x00, 0x00]],
    ["undefined simple value", [0xf7]],
    ["unassigned simple value", [0xf3]],
    ["non-preferred integer width", [0x18, 0x01]],
    ["non-preferred text-string length width", [0x78, 0x01, 0x61]],
    ["non-preferred byte-string length width", [0x58, 0x01, 0x00]],
    ["non-preferred array length width", [0x98, 0x01, 0x01]],
    ["non-preferred map length width", [0xb8, 0x01, 0x61, 0x61, 0x01]],
    ["trailing second data item", [0x01, 0x02]],
    ["non-text map key", [0xa1, 0x01, 0x01]],
    ["non-deterministic map key order", [0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x02]],
    ["invalid UTF-8 text", [0x61, 0xff]],
  ])("rejects %s", (_name, values) => {
    expect(() => codec.decode(new Uint8Array(values), decodeOptions)).toThrow();
  });

  it("accepts safe-integer endpoints and rejects out-of-range negative CBOR integers", () => {
    const maxPositive = codec.encode(Number.MAX_SAFE_INTEGER, MJKLIC_V1_CBOR_OPTIONS);
    const minNegative = codec.encode(Number.MIN_SAFE_INTEGER, MJKLIC_V1_CBOR_OPTIONS);
    // These values require CBOR uint64/int64; they must not fall back to floats.
    expect(maxPositive[0]).toBe(0x1b);
    expect(minNegative[0]).toBe(0x3b);
    expect(codec.decode(maxPositive, decodeOptions)).toBe(Number.MAX_SAFE_INTEGER);
    expect(codec.decode(minNegative, decodeOptions)).toBe(Number.MIN_SAFE_INTEGER);

    const unsafeNegative = new Uint8Array([0x3b, 0x00, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    expect(() => codec.decode(unsafeNegative, decodeOptions)).toThrow(/safe-integer/i);
  });

  it("rejects floats, unsupported values, prototype keys and malformed Unicode on encode", () => {
    expect(() => codec.encode({ amount: 1.5 } as never, MJKLIC_V1_CBOR_OPTIONS)).toThrow(/safe integer/i);
    expect(() => codec.encode(new Map([[1, "one"]]) as never, MJKLIC_V1_CBOR_OPTIONS)).toThrow(/keys must be strings/i);
    expect(() => codec.encode({ constructor: "not allowed" }, MJKLIC_V1_CBOR_OPTIONS)).toThrow(/prototype-sensitive/i);
    expect(() => codec.encode({ text: "\ud800" }, MJKLIC_V1_CBOR_OPTIONS)).toThrow(/surrogate/i);
  });

  it("applies configured byte, depth and node limits before accepting data", () => {
    const short = new CborXDeterministicCodec({ maxDocumentBytes: 64 });
    expect(() => short.decode(new Uint8Array(65), decodeOptions)).toThrow(/size limit/i);

    const shallow = new CborXDeterministicCodec({ maxNestingDepth: 2 });
    const deep = codec.encode({ a: { b: { c: 1 } } }, MJKLIC_V1_CBOR_OPTIONS);
    expect(() => shallow.decode(deep, {
      ...decodeOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNestingDepth: 2 },
    })).toThrow(/nesting/i);

    const tinyBudget = new CborXDeterministicCodec({ maxNodes: 3 });
    const manyNodes = codec.encode([1, 2, 3], MJKLIC_V1_CBOR_OPTIONS);
    expect(() => tinyBudget.decode(manyNodes, {
      ...decodeOptions,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNodes: 3 },
    })).toThrow(/node limit/i);
  });
});
