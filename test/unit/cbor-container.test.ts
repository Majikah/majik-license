import { describe, expect, it, vi } from "vitest";
import { MjklicContainerCodec } from "../../src/format/mjklic/container.js";
import type { DeterministicCborCodec } from "../../src/core/cbor/types.js";
import type { MjklicDocumentV1 } from "../../src/core/types/document.js";

const validDocument: MjklicDocumentV1 = {
  format: "MJKLIC",
  protocolVersion: 1,
  containerVersion: 1,
  payload: {
    schema: "MJKLIC-PAYLOAD",
    schemaVersion: 1,
    licenseId: "license-001",
    issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
    audience: ["com.publisher.desktop"],
    subjects: [{ subjectId: "subject-001" }],
    entitlements: [],
    validity: { issuedAt: "2026-01-01T00:00:00.000Z" },
    acceptancePolicy: { mode: "none" },
    activationPolicy: { mode: "none" },
  },
  proofs: { signatureEnvelope: { version: 2 } },
};

describe("MjklicContainerCodec", () => {
  it("routes encoding and decoding through the deterministic-CBOR port", () => {
    const bytes = new Uint8Array([0xa1, 0x01]);
    const codec: DeterministicCborCodec = {
      encode: vi.fn(() => bytes),
      decode: vi.fn(() => validDocument),
    };
    const container = new MjklicContainerCodec(codec);
    expect(container.encode(validDocument)).toEqual(bytes);
    expect(container.decode(bytes)).toEqual(validDocument);
    expect(codec.encode).toHaveBeenCalledWith(validDocument, expect.objectContaining({
      profile: "rfc8949-core-deterministic",
      mapKeyOrder: "bytewise-lexicographic",
      mapKeys: "text-only",
    }));
    expect(codec.decode).toHaveBeenCalledWith(bytes, expect.objectContaining({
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
    const codec: DeterministicCborCodec = {
      encode: () => new Uint8Array([1]),
      decode: vi.fn(() => validDocument),
    };
    const container = new MjklicContainerCodec(codec);
    expect(() => container.decode(new Uint8Array())).toThrow();
    expect(codec.decode).not.toHaveBeenCalled();
  });
});
