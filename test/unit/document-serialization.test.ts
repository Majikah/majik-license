import { describe, expect, it } from "vitest";
import { CborXDeterministicCodec } from "../../src/core/cbor/index.js";
import { DEFAULT_LICENSE_LIMITS } from "../../src/core/limits.js";
import { MajikLicenseInputError } from "../../src/core/errors/index.js";
import { MajikLicense } from "../../src/majik-license.js";
import { MajikLicense as MajikLicenseDocumentV1 } from "../../src/core/model/majik-license.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { MjklicContainerCodec } from "../../src/format/mjklic/container.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { createPendingDocument } from "../fixtures/license.js";

const codecs = {
  cbor: new CborXDeterministicCodec(),
  json: new StrictJsonCodecV1(),
};

function requireV1Model(model: ReturnType<MajikLicense["fromJSON"]>): MajikLicenseDocumentV1 {
  if (!(model instanceof MajikLicenseDocumentV1)) {
    throw new Error("Expected the registered V1 document model");
  }
  return model;
}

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

describe("V1 public document serialization lifecycle", () => {
  it("round-trips the byte-oriented V1 wire document through root, factory and container APIs", () => {
    const source = createPendingDocument("all");
    const sdk = new MajikLicense({ codecs });
    const factory = new MajikLicenseFactory(codecs);
    const container = new MjklicContainerCodec(codecs.cbor);
    const model = requireV1Model(sdk.fromJSON(source));

    const bytes = model.toBytes();
    expect(Array.from(model.toCBOR())).toEqual(Array.from(bytes));

    const wire = codecs.cbor.decode(bytes, decodeOptions) as {
      payload: {
        subjects: Array<{
          keyBindings: Array<{ keys: Array<{ publicKey: unknown }> }>;
        }>;
      };
      proofs: {
        signatureEnvelope: {
          alg: string[];
          signatures: Array<{
            signerId: unknown;
            keys: Array<{ publicKey: unknown }>;
            contentHash: { hash: unknown };
            signatures: Array<{ signature: unknown }>;
          }>;
        };
      };
    };
    expect(wire.payload.subjects[0]!.keyBindings[0]!.keys[0]!.publicKey)
      .toBeInstanceOf(Uint8Array);

    const signatureEnvelope = wire.proofs.signatureEnvelope;
    const issuerSignature = signatureEnvelope.signatures[0]!;
    expect(signatureEnvelope.alg).toEqual(["classic:ed25519"]);
    expect(issuerSignature.signerId).toBeInstanceOf(Uint8Array);
    expect(issuerSignature.keys[0]!.publicKey).toBeInstanceOf(Uint8Array);
    expect(issuerSignature.contentHash.hash).toBeInstanceOf(Uint8Array);
    expect(issuerSignature.signatures[0]!.signature).toBeInstanceOf(Uint8Array);

    expect(sdk.fromCBOR(bytes).toJSON()).toEqual(source);
    expect(sdk.deserialize(bytes).toJSON()).toEqual(source);
    expect(factory.parseCBOR(bytes).toJSON()).toEqual(source);
    expect(container.decode(bytes)).toEqual(source);
  });

  it("keeps strict JSON interchange normalized while CBOR uses schema-defined byte strings", () => {
    const source = createPendingDocument("all");
    const sdk = new MajikLicense({ codecs });
    const model = requireV1Model(sdk.fromJSON(source));

    const jsonText = model.stringifyJSON();
    expect(sdk.parseJSON(jsonText).toJSON()).toEqual(source);

    const wire = codecs.cbor.decode(model.toCBOR(), decodeOptions) as {
      payload: {
        subjects: Array<{
          keyBindings: Array<{ keys: Array<{ publicKey: unknown }> }>;
          metadata?: Record<string, unknown>;
        }>;
      };
    };
    expect(Array.from(wire.payload.subjects[0]!.keyBindings[0]!.keys[0]!.publicKey as Uint8Array))
      .toEqual([0x61, 0x62, 0x63]);
  });

  it("rejects an envelope algorithm list that does not match its signature records", () => {
    const source = createPendingDocument();
    source.proofs.signatureEnvelope.alg = [];
    const sdk = new MajikLicense({ codecs });
    const model = requireV1Model(sdk.fromJSON(source));

    expect(() => model.toCBOR()).toThrow(MajikLicenseInputError);
  });

  it("rejects secret-bearing documents before model serialization", () => {
    const sdk = new MajikLicense({ codecs });
    const source = createPendingDocument();
    const poisoned = {
      ...source,
      payload: {
        ...source.payload,
        subjects: [{
          ...source.payload.subjects[0]!,
          metadata: { privateKey: "must never serialize" },
        }],
      },
    };

    expect(() => sdk.fromJSON(poisoned)).toThrow(/must never contain/i);
  });
});
