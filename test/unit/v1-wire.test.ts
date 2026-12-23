import { describe, expect, it } from "vitest";
import {
  MajikSignatureEnvelopeV2,
  MajikSignatureRecordV2,
} from "@majikah/majik-signature";
import { CborXDeterministicCodec, MJKLIC_V1_CBOR_OPTIONS } from "../../src/core/cbor/index.js";
import { DEFAULT_LICENSE_LIMITS } from "../../src/core/limits.js";
import { validateLicenseDocumentV1 } from "../../src/core/validation/document-validator.js";
import { MajikSignatureV2CborWireCodec } from "../../src/adapters/majik-signature/v2-cbor-wire-codec.js";
import {
  MajikLicenseV1WireMapper,
  v1PayloadFromCborWire,
  v1PayloadToCborWire,
} from "../../src/protocol/v1/wire.js";
import { toV1CborValue } from "../../src/protocol/v1/payload-wire.js";
import { DeterministicCborV1PayloadCanonicalizer } from "../../src/protocol/v1/canonical.js";
import { MajikLicenseV1CborWireCodec } from "../../src/protocol/v1/cbor-wire-codec.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import type { LicensePayloadV1 } from "../../src/core/types/payload.js";
import { createPendingDocument } from "../fixtures/license.js";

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

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function repeatedHex(byte: number, length: number): string {
  return byte.toString(16).padStart(2, "0").repeat(length);
}

function createSignatureRecord() {
  return MajikSignatureRecordV2.fromJSON({
    version: 2,
    payloadVersion: 2,
    signerId: bytesToBase64(new Uint8Array(32).fill(9)),
    keys: [{
      id: "classic:ed25519",
      publicKey: bytesToBase64(new Uint8Array(32).fill(7)),
    }],
    contentHash: {
      alg: "hash:sha-256",
      hash: repeatedHex(4, 32),
    },
    timestamp: "2026-01-01T00:00:00.000Z",
    signatures: [{
      alg: "classic:ed25519",
      signature: bytesToBase64(new Uint8Array(64).fill(5)),
    }],
  }).toJSON();
}

function createDocumentWithFinalization() {
  const signerId = bytesToBase64(new Uint8Array(32).fill(9));
  const publicKey = bytesToBase64(new Uint8Array(32).fill(7));
  const unsignedEnvelope = MajikSignatureEnvelopeV2.empty().withPolicy(
    {
      signers: {
        mode: "allowlist",
        allowedSigners: [{
          signerId,
          keys: [{ id: "classic:ed25519", publicKey }],
        }],
      },
      algorithms: {
        mode: "allowlist",
        allowedAlgorithms: ["classic:ed25519"],
      },
    },
    signerId,
  );
  const policyHash = unsignedEnvelope.createPolicyHash(["classic:ed25519"]).toJSON();
  const record = MajikSignatureRecordV2.fromJSON({
    ...createSignatureRecord(),
    policyHash,
  }).toJSON();
  const envelope = MajikSignatureEnvelopeV2.fromJSON({
    ...unsignedEnvelope.toJSON(),
    alg: ["classic:ed25519"],
    signatures: [record],
    seal: {
      hash: { alg: "hash:sha-256", hash: repeatedHex(6, 32) },
      timestamp: "2026-01-01T00:00:00.000Z",
      sealedBy: signerId,
      payloadVersion: 2,
    },
  }).toJSON();
  const pending = createPendingDocument("all");
  const payload = {
    ...pending.payload,
    subjects: [{
      ...pending.payload.subjects[0]!,
      metadata: { valueThatLooksBinary: "AQID" },
    }],
  };
  return {
    ...pending,
    payload,
    proofs: {
      signatureEnvelope: envelope,
      finalizationAttestation: {
        statement: {
          protocolVersion: 1 as const,
          payloadSchemaVersion: 1 as const,
          containerVersion: 1 as const,
          licenseId: "license-001",
          issuerId: "publisher.example",
          payloadDigest: { algorithm: "sha-256", value: repeatedHex(1, 32) },
          sealedEnvelopeDigest: { algorithm: "sha-256", value: repeatedHex(2, 32) },
          sealHash: { algorithm: "sha-256", value: repeatedHex(3, 32) },
          sealTimestamp: "2026-01-01T00:00:00.000Z",
          sealedBy: "issuer-fingerprint",
          requiredAlgorithms: ["classic:ed25519"],
          finalizedAt: "2026-01-01T00:00:01.000Z",
        },
        issuerSignature: record,
      },
    },
  };
}

describe("MJKLIC V1 CBOR wire mapping", () => {
  it("constructs detached CBOR values without trusting broad domain assertions", () => {
    const bytes = new Uint8Array([1, 2, 3]);
    const nested = new Map<string, unknown>([["bytes", bytes], ["label", "metadata"]]);
    const converted = toV1CborValue({ nested });
    if (converted === null || typeof converted !== "object" || !("nested" in converted)) {
      throw new Error("Expected a converted CBOR object");
    }
    const nestedValue = converted.nested;
    expect(nestedValue).toBeInstanceOf(Map);
    if (!(nestedValue instanceof Map)) throw new Error("Expected a converted CBOR map");

    expect(nestedValue.get("bytes")).toEqual(bytes);
    expect(nestedValue.get("bytes")).not.toBe(bytes);
    expect(nestedValue.get("label")).toBe("metadata");
    expect(() => toV1CborValue({ value: Number.NaN })).toThrow(/safe integer/i);
    expect(() => toV1CborValue(Object.defineProperty({}, "value", {
      enumerable: true,
      get: () => "not-data",
    }))).toThrow(/data properties/i);
  });

  it("maps only subject public-key fields to byte strings and leaves metadata text intact", () => {
    const pending = createPendingDocument("all");
    const payload = {
      ...pending.payload,
      subjects: [{
        ...pending.payload.subjects[0]!,
        metadata: { literal: "AQID" },
      }],
    } as LicensePayloadV1;

    const wire = v1PayloadToCborWire(payload) as unknown as {
      subjects: Array<{
        keyBindings: Array<{ keys: Array<{ publicKey: Uint8Array }> }>;
        metadata: { literal: string };
      }>;
    };

    expect(wire.subjects[0]!.keyBindings[0]!.keys[0]!.publicKey)
      .toEqual(new Uint8Array([0x61, 0x62, 0x63]));
    expect(wire.subjects[0]!.metadata.literal).toBe("AQID");
  });

  it("round-trips complete V1 document, V2 envelope, finalization signature and digest byte fields", () => {
    const cbor = new CborXDeterministicCodec();
    const signatures = new MajikSignatureV2CborWireCodec();
    const mapper = new MajikLicenseV1WireMapper(signatures);
    const wireCodec = new MajikLicenseV1CborWireCodec(cbor, { signatureWireCodec: signatures });
    const document = validateLicenseDocumentV1(createDocumentWithFinalization());

    const wireValue = mapper.documentToWire(document) as unknown as {
      payload: { subjects: Array<{ keyBindings: Array<{ keys: Array<{ publicKey: Uint8Array }> }> }> };
      proofs: {
        signatureEnvelope: {
          signatures: Array<{ contentHash: { hash: Uint8Array } }>;
          policy: {
            issuerSignerId: Uint8Array;
            signers: { allowedSigners: Array<{ signerId: Uint8Array; keys: Array<{ publicKey: Uint8Array }> }> };
            algorithms: { mode: string };
          };
          seal: { hash: { hash: Uint8Array }; sealedBy: Uint8Array };
        };
        finalizationAttestation: { statement: { payloadDigest: { hash: Uint8Array } } };
      };
    };

    expect(wireValue.payload.subjects[0]!.keyBindings[0]!.keys[0]!.publicKey)
      .toBeInstanceOf(Uint8Array);
    expect(wireValue.proofs.signatureEnvelope.signatures[0]!.contentHash.hash)
      .toBeInstanceOf(Uint8Array);
    expect(wireValue.proofs.signatureEnvelope.policy.issuerSignerId)
      .toBeInstanceOf(Uint8Array);
    expect(wireValue.proofs.signatureEnvelope.policy.signers.allowedSigners[0]!.signerId)
      .toBeInstanceOf(Uint8Array);
    expect(wireValue.proofs.signatureEnvelope.policy.signers.allowedSigners[0]!.keys[0]!.publicKey)
      .toBeInstanceOf(Uint8Array);
    expect(wireValue.proofs.signatureEnvelope.seal.hash.hash)
      .toBeInstanceOf(Uint8Array);
    expect(wireValue.proofs.signatureEnvelope.seal.sealedBy)
      .toBeInstanceOf(Uint8Array);
    expect(wireValue.proofs.finalizationAttestation.statement.payloadDigest.hash)
      .toBeInstanceOf(Uint8Array);

    const bytes = cbor.encode(wireValue, MJKLIC_V1_CBOR_OPTIONS);
    const decodedWire = cbor.decode(bytes, decodeOptions);
    const restored = mapper.documentFromWire(decodedWire);
    const validatedRestored = validateLicenseDocumentV1(restored);
    const codecRoundTrip = wireCodec.decode(wireCodec.encode(document));

    expect(validatedRestored).toEqual(document);
    expect(codecRoundTrip).toEqual(document);
  });

  it("round-trips Base64url characters that require URL-safe substitutions", () => {
    const pending = createPendingDocument("all");
    const payload = {
      ...pending.payload,
      subjects: [{
        ...pending.payload.subjects[0]!,
        keyBindings: [{
          ...pending.payload.subjects[0]!.keyBindings![0]!,
          keys: [{
            ...pending.payload.subjects[0]!.keyBindings![0]!.keys[0]!,
            publicKey: "-_8",
          }],
        }],
      }],
    } as LicensePayloadV1;

    const restored = v1PayloadFromCborWire(v1PayloadToCborWire(payload));
    expect(restored).toMatchObject({
      subjects: [{
        keyBindings: [{ keys: [{ publicKey: "-_8" }] }],
      }],
    });
  });

  it("rejects non-canonical Base64url public-key values", () => {
    const document = createPendingDocument("all");
    const payload = {
      ...document.payload,
      subjects: [{
        ...document.payload.subjects[0]!,
        keyBindings: [{
          ...document.payload.subjects[0]!.keyBindings![0]!,
          keys: [{
            ...document.payload.subjects[0]!.keyBindings![0]!.keys[0]!,
            publicKey: "YWJj=",
          }],
        }],
      }],
    } as LicensePayloadV1;
    expect(() => v1PayloadToCborWire(payload)).toThrow(/canonical unpadded Base64url/i);
  });

  it("maps equivalent JSON and object payloads to identical canonical signed bytes", () => {
    const cbor = new CborXDeterministicCodec();
    const json = new StrictJsonCodecV1();
    const canonicalizer = new DeterministicCborV1PayloadCanonicalizer(cbor);
    const payload = createPendingDocument("all").payload as LicensePayloadV1;
    const jsonText = json.encode(payload);
    const decodedJson = json.decode(jsonText, {
      limits: DEFAULT_LICENSE_LIMITS,
      rejectDuplicateObjectKeys: true,
      rejectPrototypeSensitiveKeys: true,
    }) as LicensePayloadV1;

    expect(canonicalizer.encode(decodedJson)).toEqual(canonicalizer.encode(payload));
  });

  it("rejects secret-bearing document data before producing a binary representation", () => {
    const cbor = new CborXDeterministicCodec();
    const wireCodec = new MajikLicenseV1CborWireCodec(cbor);
    const document = createPendingDocument();
    const poisoned = {
      ...document,
      payload: {
        ...document.payload,
        subjects: [{
          ...document.payload.subjects[0]!,
          metadata: { privateKey: "must-never-serialize" },
        }],
      },
    };

    expect(() => wireCodec.encode(poisoned as never)).toThrow(/must never contain/i);
  });

  it("canonicalizes signed V1 payload bytes using CBOR byte strings for public keys", () => {
    const cbor = new CborXDeterministicCodec();
    const canonicalizer = new DeterministicCborV1PayloadCanonicalizer(cbor);
    const payload = createPendingDocument("all").payload as LicensePayloadV1;
    const bytes = canonicalizer.encode(payload);
    const decoded = cbor.decode(bytes, decodeOptions) as {
      subjects: Array<{ keyBindings: Array<{ keys: Array<{ publicKey: Uint8Array }> }> }>;
    };

    expect(decoded.subjects[0]!.keyBindings[0]!.keys[0]!.publicKey)
      .toEqual(new Uint8Array([0x61, 0x62, 0x63]));

    const reordered = Object.fromEntries(Object.entries(payload).reverse()) as unknown as LicensePayloadV1;
    // Compare the actual wire bytes, not typed-array object metadata/prototypes.
    expect(Array.from(canonicalizer.encode(reordered))).toEqual(Array.from(bytes));
  });
});
