import { describe, expect, it } from "vitest";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import {
  computeActivationRecipientKeyBindingDigestV1,
} from "../../src/activation/enrollment.js";
import type { SubjectKeyBinding } from "../../src/core/types/key.js";

const cbor = new CborXDeterministicCodec();

function binding(overrides: Partial<SubjectKeyBinding> = {}): SubjectKeyBinding {
  return {
    fingerprint: "recipient-fingerprint",
    keys: [
      {
        keyId: "Ed25519",
        algorithmId: "Ed25519",
        encoding: "base64url",
        publicKey: "AQIDBA",
      },
      {
        keyId: "ML-DSA-65",
        algorithmId: "ML-DSA-65",
        encoding: "base64url",
        publicKey: "BQYHCA",
      },
    ],
    ...overrides,
  };
}

describe("activation-time recipient key enrollment", () => {
  it("computes a stable digest for the complete sorted public-key descriptor set", () => {
    const original = binding();
    const reversed = binding({ keys: [...original.keys].reverse() });

    expect(computeActivationRecipientKeyBindingDigestV1(original, cbor))
      .toEqual(computeActivationRecipientKeyBindingDigestV1(reversed, cbor));
  });

  it("changes the digest when any public descriptor changes", () => {
    const original = binding();
    const changed = binding({
      keys: [
        original.keys[0]!,
        { ...original.keys[1]!, publicKey: "CQoLDA" },
      ],
    });

    expect(computeActivationRecipientKeyBindingDigestV1(original, cbor))
      .not.toEqual(computeActivationRecipientKeyBindingDigestV1(changed, cbor));
  });

  it("rejects empty, duplicate-algorithm, and non-canonical key sets", () => {
    expect(() => computeActivationRecipientKeyBindingDigestV1(
      binding({ keys: [] }),
      cbor,
    )).toThrow(/1 to 32 public keys/i);

    expect(() => computeActivationRecipientKeyBindingDigestV1(
      binding({
        keys: [
          { keyId: "Ed25519", algorithmId: "Ed25519", encoding: "base64url", publicKey: "AQID" },
          { keyId: "Ed25519", algorithmId: "Ed25519", encoding: "base64url", publicKey: "BAUG" },
        ],
      }),
      cbor,
    )).toThrow(/duplicate algorithms/i);

    expect(() => computeActivationRecipientKeyBindingDigestV1(
      binding({
        keys: [
          { keyId: "Ed25519", algorithmId: "Ed25519", encoding: "base64url", publicKey: "not base64url!" },
        ],
      }),
      cbor,
    )).toThrow(/not canonical/i);
  });
});
