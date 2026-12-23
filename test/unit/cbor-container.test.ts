import { describe, expect, it, vi } from "vitest";
import { MjklicContainerCodec } from "../../src/format/mjklic/container.js";
import { CborXDeterministicCodec } from "../../src/core/cbor/index.js";
import { DEFAULT_LICENSE_LIMITS } from "../../src/core/limits.js";
import type { CborDecodeOptions, CborEncodeOptions, CborValue, DeterministicCborCodec } from "../../src/core/cbor/types.js";
import type { MjklicDocumentV1 } from "../../src/core/types/document.js";
import { createPendingDocument, createPendingWireDocument } from "../fixtures/license.js";

const validDocument: MjklicDocumentV1 = createPendingDocument();
const validWireDocument = createPendingWireDocument();

describe("MjklicContainerCodec", () => {
  it("routes encoding and decoding through the deterministic-CBOR port", () => {
    const bytes = new Uint8Array([0xa1, 0x01]);
    const encode = vi.fn((_value: CborValue, _options: CborEncodeOptions) => bytes);
    const decode = vi.fn((_bytes: Uint8Array, _options: CborDecodeOptions) => validWireDocument);
    const codec: DeterministicCborCodec = { encode, decode };
    const container = new MjklicContainerCodec(codec);
    expect(Array.from(container.encode(validDocument))).toEqual(Array.from(bytes));
    expect(container.decode(bytes)).toEqual(validDocument);
    expect(encode).toHaveBeenCalledOnce();
    expect(encode.mock.calls[0]![0]).not.toBe(validDocument);
    expect(encode.mock.calls[0]![1]).toMatchObject({
      profile: "rfc8949-core-deterministic",
      mapKeyOrder: "bytewise-lexicographic",
      mapKeys: "text-only",
    });
    expect(decode).toHaveBeenCalledWith(bytes, expect.objectContaining({
      requireDeterministic: true,
      allowTags: false,
      allowIndefiniteLengths: false,
      profile: "rfc8949-core-deterministic",
      mapKeys: "text-only",
      rejectDuplicateMapKeys: true,
      rejectTrailingData: true,
    }));
  });

  it("rejects empty and oversized input before CBOR decoding", () => {
    const decode = vi.fn(() => validWireDocument);
    const codec: DeterministicCborCodec = {
      encode: () => new Uint8Array([1]),
      decode,
    };
    const limits = { ...DEFAULT_LICENSE_LIMITS, maxDocumentBytes: 64 };
    const container = new MjklicContainerCodec(codec, limits);

    expect(() => container.decode(new Uint8Array())).toThrow();
    expect(() => container.decode(new Uint8Array(65))).toThrow(/size limit/i);
    expect(decode).not.toHaveBeenCalled();
  });

  it.each([
    ["truncated map header", [0xa1]],
    ["truncated uint64 argument", [0x1b, 0x00, 0x01]],
    ["truncated text string", [0x63, 0x61]],
    ["truncated array item", [0x81]],
    ["indefinite-length array", [0x9f, 0xff]],
    ["reserved additional information", [0x1c]],
    ["CBOR tag", [0xc0, 0x00]],
    ["invalid UTF-8 text", [0x61, 0xff]],
    ["duplicate map key", [0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02]],
    ["second top-level data item", [0x01, 0x02]],
    ["valid CBOR with an invalid document root", [0x80]],
  ])("rejects malformed .mjklic container input: %s", (_name, values) => {
    const container = new MjklicContainerCodec(new CborXDeterministicCodec());
    expect(() => container.decode(new Uint8Array(values))).toThrow();
  });

  it("rejects every truncated prefix and concatenated documents at the container boundary", () => {
    const container = new MjklicContainerCodec(new CborXDeterministicCodec());
    const encoded = container.encode(validDocument);

    expect(encoded.byteLength).toBeGreaterThan(1);
    for (let length = 0; length < encoded.byteLength; length += 1) {
      expect(
        () => container.decode(encoded.slice(0, length)),
        `truncated prefix length ${length}`,
      ).toThrow();
    }

    const concatenated = new Uint8Array(encoded.byteLength * 2);
    concatenated.set(encoded);
    concatenated.set(encoded, encoded.byteLength);
    expect(() => container.decode(concatenated)).toThrow(/exactly one|trailing/i);
  });
});
