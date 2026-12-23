import { describe, expect, it } from "vitest";
import { validateLicenseDocumentV1 } from "../../src/core/validation/document-validator.js";
import { MajikLicenseLimitError } from "../../src/core/errors/index.js";

interface TestDocument {
  format: string;
  protocolVersion: number;
  containerVersion: number;
  payload: Record<string, unknown>;
  proofs: {
    signatureEnvelope: Record<string, unknown>;
    finalizationAttestation?: unknown;
  };
}

const document = (): TestDocument => ({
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
  proofs: { signatureEnvelope: { version: 2, signatures: [{}] } },
});

describe("validateLicenseDocumentV1", () => {
  it("validates the MJKLIC V1 outer document and V2 envelope version separately", () => {
    const value = validateLicenseDocumentV1(document());
    expect(value.protocolVersion).toBe(1);
    expect(value.containerVersion).toBe(1);
    expect(value.proofs.signatureEnvelope.version).toBe(2);
  });

  it("requires the mandatory issuer signature record even while a license is pending", () => {
    const unsignedPending = document();
    unsignedPending.proofs.signatureEnvelope.signatures = [];
    expect(() => validateLicenseDocumentV1(unsignedPending)).toThrow(MajikLicenseLimitError);
  });

  it("rejects unsupported protocol, container and signature-envelope versions", () => {
    expect(() => validateLicenseDocumentV1({ ...document(), protocolVersion: 2 })).toThrow(/protocol version/);
    expect(() => validateLicenseDocumentV1({ ...document(), containerVersion: 2 })).toThrow(/container version/);
    const value = document();
    value.proofs.signatureEnvelope.version = 1;
    expect(() => validateLicenseDocumentV1(value)).toThrow(/Majik Signature V2/);
  });

  it("bounds total signature records, including the mandatory issuer record, before cryptographic verification", () => {
    const issuerOnly = document();
    expect(() => validateLicenseDocumentV1(issuerOnly, { maxSignatureProofs: 1 })).not.toThrow();

    const overLimit = document();
    overLimit.proofs.signatureEnvelope.signatures = [{ issuer: true }, { recipient: true }];
    expect(() => validateLicenseDocumentV1(overLimit, { maxSignatureProofs: 1 }))
      .toThrow(MajikLicenseLimitError);
  });

  it("rejects secret-bearing fields even when nested in proof data", () => {
    const value = document();
    value.proofs.signatureEnvelope.privateKey = "not-allowed";
    expect(() => validateLicenseDocumentV1(value)).toThrow(/must never contain/);
  });

  it("bounds recursive scans by node count and nesting depth", () => {
    expect(() => validateLicenseDocumentV1(document(), { maxNodes: 4 })).toThrow(MajikLicenseLimitError);
    expect(() => validateLicenseDocumentV1(document(), { maxNestingDepth: 2 })).toThrow(MajikLicenseLimitError);
  });

  it("rejects mismatched finalization license context", () => {
    const value = document();
    value.proofs.finalizationAttestation = {
      statement: {
        protocolVersion: 1,
        payloadSchemaVersion: 1,
        containerVersion: 1,
        licenseId: "other-license",
        issuerId: "publisher.example",
        payloadDigest: { algorithm: "sha-256", value: "digest" },
        sealedEnvelopeDigest: { algorithm: "sha-256", value: "digest" },
        sealHash: { algorithm: "sha-256", value: "digest" },
        sealTimestamp: "2026-01-01T00:00:00.000Z",
        sealedBy: "issuer-fingerprint",
        requiredAlgorithms: ["classic:ed25519"],
        finalizedAt: "2026-01-01T00:00:00.000Z",
      },
      issuerSignature: { version: 2 },
    };
    expect(() => validateLicenseDocumentV1(value)).toThrow(/does not match/);
  });
  it("clones and freezes nested signature-envelope data", () => {
    const value = document();
    const sourceRecord = { details: { role: "issuer" } };
    value.proofs.signatureEnvelope.signatures = [sourceRecord];

    const validated = validateLicenseDocumentV1(value);
    sourceRecord.details.role = "mutated";

    const signatures = validated.proofs.signatureEnvelope.signatures;
    expect(signatures).toEqual([{ details: { role: "issuer" } }]);
    expect(Object.isFrozen(validated)).toBe(true);
    expect(Object.isFrozen(signatures)).toBe(true);
    if (!Array.isArray(signatures)) throw new Error("Expected normalized signature records to be an array");
    const firstSignature: import("../../src/core/types/common.js").JsonValue | undefined = signatures[0];
    if (firstSignature === undefined) throw new Error("Expected one normalized signature record");
    expect(Object.isFrozen(firstSignature)).toBe(true);
  });

});
