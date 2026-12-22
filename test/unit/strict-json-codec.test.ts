import { describe, expect, it } from "vitest";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { DEFAULT_LICENSE_LIMITS } from "../../src/core/limits.js";

const codec = new StrictJsonCodecV1();
const options = {
  limits: DEFAULT_LICENSE_LIMITS,
  rejectDuplicateObjectKeys: true,
  rejectPrototypeSensitiveKeys: true,
} as const;

describe("StrictJsonCodecV1", () => {
  it("round-trips JSON-compatible values with safe integer numbers", () => {
    const input = {
      format: "MJKLIC",
      version: 1,
      enabled: true,
      nothing: null,
      list: ["text", 0, -1, Number.MAX_SAFE_INTEGER],
      nested: { escaped: "quote: \" and newline: \n" },
    };
    const encoded = codec.encode(input);
    expect(codec.decode(encoded, options)).toEqual(input);
  });

  it("rejects duplicate keys at every nesting depth, including escaped key spellings", () => {
    expect(() => codec.decode('{"a":1,"a":2}', options)).toThrow(/duplicate/i);
    expect(() => codec.decode('{"outer":{"a":1,"\\u0061":2}}', options)).toThrow(/duplicate/i);
  });

  it("rejects prototype-sensitive keys before creating ordinary object properties", () => {
    expect(() => codec.decode('{"__proto__":{"polluted":true}}', options)).toThrow(/prototype-sensitive/i);
    expect(() => codec.decode('{"nested":{"constructor":1}}', options)).toThrow(/prototype-sensitive/i);
    expect(() => codec.decode('{"prototype":1}', options)).toThrow(/prototype-sensitive/i);
  });

  it("normalizes negative zero to the single canonical integer zero", () => {
    const decoded = codec.decode('{"value":-0}', options) as { value: number };
    expect(Object.is(decoded.value, -0)).toBe(false);
    expect(decoded.value).toBe(0);
    expect(codec.encode({ value: -0 })).toBe('{"value":0}');
  });

  it("rejects non-safe-integer numeric values and malformed number syntax", () => {
    expect(() => codec.decode('{"value":1.5}', options)).toThrow(/safe integers/i);
    expect(() => codec.decode('{"value":9007199254740992}', options)).toThrow(/safe integers/i);
    expect(() => codec.decode('{"value":01}', options)).toThrow();
    expect(() => codec.decode('{"value":1e-3}', options)).toThrow(/safe integers/i);
  });

  it("rejects unpaired UTF-16 surrogates, including escaped surrogates", () => {
    expect(() => codec.decode('"\\ud800"', options)).toThrow(/surrogate/i);
    expect(() => codec.encode({ value: "\ud800" })).toThrow(/surrogate/i);
  });

  it("rejects trailing data and invalid JSON strings", () => {
    expect(() => codec.decode('{"a":1} {"b":2}', options)).toThrow(/trailing/i);
    expect(() => codec.decode('"line\nbreak"', options)).toThrow(/control character/i);
    expect(() => codec.decode('{"a":"\\q"}', options)).toThrow(/escape/i);
  });

  it("enforces document, string, nesting and aggregate node limits", () => {
    const documentOptions = {
      ...options,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxDocumentBytes: 12 },
    };
    const stringOptions = {
      ...options,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxMetadataStringBytes: 8 },
    };
    const depthOptions = {
      ...options,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNestingDepth: 2 },
    };
    const nodeOptions = {
      ...options,
      limits: { ...DEFAULT_LICENSE_LIMITS, maxNodes: 4 },
    };

    expect(() => codec.decode('{"this is too long":1}', documentOptions)).toThrow(/document-size/i);
    expect(() => codec.decode('{"value":"123456789"}', stringOptions)).toThrow(/string byte limit/i);
    expect(() => codec.decode('{"a":{"b":{"c":1}}}', depthOptions)).toThrow(/nesting-depth/i);
    expect(() => codec.decode('{"a":[1,2,3]}', nodeOptions)).toThrow(/aggregate node/i);
  });

  it("rejects unsupported JavaScript values during JSON serialization", () => {
    expect(() => codec.encode({ amount: 1.25 })).toThrow(/safe integers/i);
    expect(() => codec.encode({ absent: undefined })).toThrow(/non-JSON value/i);
    expect(() => codec.encode(new Uint8Array([1, 2, 3]))).toThrow(/plain object/i);
  });
});
