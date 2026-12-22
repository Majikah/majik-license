import { describe, expect, it, vi } from "vitest";
import { MajikLicense } from "../../src/core/model/majik-license.js";
import {
  MajikLicenseConfigurationError,
  MajikLicenseInputError,
  MajikLicenseParseError,
} from "../../src/core/errors/index.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { createLicenseCodecs, createPendingDocument, createPendingWireDocument } from "../fixtures/license.js";
import type { LicenseDocumentCodecs } from "../../src/factory/types.js";
import type { DeterministicCborCodec } from "../../src/core/cbor/types.js";

describe("MajikLicenseFactory", () => {
  it("creates validated unsigned drafts through the shared static factory boundary", () => {
    const draft = MajikLicenseFactory.createDraft({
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
    });
    expect(draft.payload.licenseId).toBe("license-001");
    expect(Object.isFrozen(draft.payload)).toBe(true);
  });

  it("parses a normalized document into an immutable MajikLicense", () => {
    const factory = new MajikLicenseFactory(createLicenseCodecs());
    const license = factory.fromJSON(createPendingDocument());
    expect(license).toBeInstanceOf(MajikLicense);
    expect(license.isPending).toBe(true);
    expect(license.isFinalized).toBe(false);
    expect(license.payload.licenseId).toBe("license-001");
    expect(Object.isFrozen(license.document)).toBe(true);
  });

  it("resolves effective subject entitlements as the additive common-plus-subject union", () => {
    const document = createPendingDocument();
    const subject = document.payload.subjects[0]!;
    const commonGrant = {
      name: "feature.common",
      scope: { kind: "license" as const },
      value: true,
    };
    const subjectGrant = {
      name: "feature.private",
      scope: { kind: "subject" as const, subjectId: "subject-001" },
      quantity: 5,
      unit: "seats",
    };
    const license = new MajikLicenseFactory(createLicenseCodecs()).fromJSON({
      ...document,
      payload: {
        ...document.payload,
        entitlements: [commonGrant],
        subjects: [{
          ...subject,
          entitlements: [subjectGrant],
        }],
      },
    });

    expect(license.getEntitlements()).toEqual([commonGrant]);
    expect(license.getEntitlements("subject-001")).toEqual([commonGrant, subjectGrant]);
    expect(license.getEntitlements("unknown-subject")).toEqual([]);
    expect(license.hasEntitlement("feature.common", "subject-001")).toBe(true);
    expect(license.hasEntitlement("feature.private", "subject-001")).toBe(true);
    expect(license.hasEntitlement("feature.private")).toBe(false);
  });

  it("enforces strict JSON codec options and parses JSON text", () => {
    const base = createLicenseCodecs();
    const decode = vi.fn(() => createPendingDocument());
    const codecs: LicenseDocumentCodecs = {
      ...base,
      json: {
        decode,
        encode: base.json.encode,
      },
    };
    const factory = new MajikLicenseFactory(codecs);
    const license = factory.parseJSON(JSON.stringify(createPendingDocument()));
    expect(license.payload.licenseId).toBe("license-001");
    expect(decode).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({
      rejectDuplicateObjectKeys: true,
      rejectPrototypeSensitiveKeys: true,
    }));
  });

  it("enforces strict deterministic-CBOR options during parsing", () => {
    const base = createLicenseCodecs();
    const decode = vi.fn(() => createPendingWireDocument());
    const cbor: DeterministicCborCodec = {
      encode: base.cbor.encode,
      decode,
    };
    const factory = new MajikLicenseFactory({ ...base, cbor });
    const license = factory.parseCBOR(new Uint8Array([0xa1, 0x01]));
    expect(license.payload.licenseId).toBe("license-001");
    expect(decode).toHaveBeenCalledWith(expect.any(Uint8Array), expect.objectContaining({
      profile: "rfc8949-core-deterministic",
      requireDeterministic: true,
      allowTags: false,
      allowIndefiniteLengths: false,
      mapKeys: "text-only",
      rejectDuplicateMapKeys: true,
      rejectTrailingData: true,
    }));
  });

  it("requires an explicit supported binary format", () => {
    const factory = new MajikLicenseFactory(createLicenseCodecs());
    expect(() => factory.parse(new Uint8Array([1]), undefined as never)).toThrow(MajikLicenseInputError);
    expect(() => factory.parse(new Uint8Array([1]), { format: "json" } as never)).toThrow(MajikLicenseInputError);
  });

  it("rejects empty and oversized byte input before decoding", () => {
    const base = createLicenseCodecs();
    const decode = vi.fn(() => createPendingDocument());
    const factory = new MajikLicenseFactory({
      ...base,
      cbor: { encode: base.cbor.encode, decode },
    }, { limits: { maxDocumentBytes: 8 } });
    expect(() => factory.parseCBOR(new Uint8Array())).toThrow(MajikLicenseParseError);
    expect(() => factory.parseCBOR(new Uint8Array(9))).toThrow();
    expect(decode).not.toHaveBeenCalled();
  });

  it("serializes and parses the V1 wire representation through the factory", () => {
    const codecs = {
      cbor: new CborXDeterministicCodec(),
      json: new StrictJsonCodecV1(),
    };
    const factory = new MajikLicenseFactory(codecs);
    const license = factory.fromJSON(createPendingDocument("all"));
    const bytes = license.toBytes();

    expect(Array.from(bytes)).toEqual(Array.from(license.toCBOR()));
    expect(factory.parseCBOR(bytes).toJSON()).toEqual(license.toJSON());
  });

  it("rejects missing codec implementations as configuration errors", () => {
    expect(() => new MajikLicenseFactory({} as never)).toThrow(MajikLicenseConfigurationError);
  });

  it("never creates a license from an unvalidated document bypass", () => {
    expect(() => MajikLicense.fromDocument({
      format: "MJKLIC",
      protocolVersion: 99,
      containerVersion: 1,
    }, createLicenseCodecs())).toThrow();
  });

  it("preserves typed validation errors when parsing JSON", () => {
    const factory = new MajikLicenseFactory(createLicenseCodecs());
    expect(() => factory.fromJSON({ unexpected: true })).toThrow(MajikLicenseInputError);
  });
});
