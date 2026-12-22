import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import type { DeterministicCborCodec } from "../../src/core/cbor/types.js";
import type { LicenseDocumentCodecs } from "../../src/factory/types.js";
import type { VerificationResult } from "../../src/core/types/result.js";
import type { ActivationStatus } from "../../src/core/types/activation.js";

export function createLicenseCodecs(): LicenseDocumentCodecs {
  const cbor: DeterministicCborCodec = {
    encode: () => new Uint8Array([0xa1, 0x01]),
    decode: () => createPendingDocument(),
  };
  return {
    cbor,
    json: {
      decode: (text) => JSON.parse(text) as unknown,
      encode: (value) => {
        const encoded = JSON.stringify(value);
        if (encoded === undefined) throw new TypeError("JSON codec cannot encode undefined");
        return encoded;
      },
    },
  };
}

export function createPendingDocument(
  acceptanceMode: "none" | "all" = "none",
  activationMode: "none" | "required" = "none",
) {
  return {
    format: "MJKLIC" as const,
    protocolVersion: 1 as const,
    containerVersion: 1 as const,
    payload: {
      schema: "MJKLIC-PAYLOAD" as const,
      schemaVersion: 1 as const,
      licenseId: "license-001",
      issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
      audience: ["com.publisher.desktop"],
      subjects: acceptanceMode === "none"
        ? [{ subjectId: "subject-001" }]
        : [{
            subjectId: "subject-001",
            acceptanceKeyBindingFingerprint: "subject-key-fingerprint",
            keyBindings: [{
              fingerprint: "subject-key-fingerprint",
              keys: [{
                keyId: "ed25519",
                algorithmId: "classic:ed25519",
                encoding: "base64url" as const,
                publicKey: "YWJj",
              }],
            }],
          }],
      entitlements: [{
        name: "feature.premium",
        scope: { kind: "license" as const },
        quantity: 5,
      }],
      validity: { issuedAt: "2026-01-01T00:00:00.000Z" },
      acceptancePolicy: acceptanceMode === "none"
        ? { mode: "none" as const }
        : { mode: "all" as const },
      activationPolicy: activationMode === "none"
        ? { mode: "none" as const }
        : { mode: "required" as const },
    },
    proofs: {
      signatureEnvelope: { version: 2 as const, alg: [] as string[], signatures: [] as never[] },
    },
  };
}

export function createFinalizedDocument(activationMode: "none" | "required" = "none") {
  const document = createPendingDocument("none", activationMode);
  return {
    ...document,
    proofs: {
      signatureEnvelope: { version: 2 as const, alg: [] as string[], signatures: [] as never[] },
      finalizationAttestation: {
        statement: {
          protocolVersion: 1 as const,
          payloadSchemaVersion: 1 as const,
          containerVersion: 1 as const,
          licenseId: "license-001",
          issuerId: "publisher.example",
          payloadDigest: { algorithm: "sha-256", value: "payload-digest" },
          sealedEnvelopeDigest: { algorithm: "sha-256", value: "envelope-digest" },
          sealHash: { algorithm: "sha-256", value: "seal-digest" },
          sealTimestamp: "2026-01-01T00:00:00.000Z",
          sealedBy: "issuer-fingerprint",
          requiredAlgorithms: ["classic:ed25519", "pq:ml-dsa-87"],
          finalizedAt: "2026-01-01T00:00:01.000Z",
        },
        issuerSignature: { algorithm: "classic:ed25519", signature: "c2lnbmF0dXJl" },
      },
    },
  };
}

export function createPendingLicense(
  acceptanceMode: "none" | "all" = "none",
  activationMode: "none" | "required" = "none",
) {
  const factory = new MajikLicenseFactory(createLicenseCodecs());
  return factory.fromJSON(createPendingDocument(acceptanceMode, activationMode));
}

export function createFinalizedLicense(activationMode: "none" | "required" = "none") {
  const factory = new MajikLicenseFactory(createLicenseCodecs());
  return factory.fromJSON(createFinalizedDocument(activationMode));
}

export function validVerificationResult(
  valid = true,
  activationStatus: ActivationStatus = "not-required",
): VerificationResult {
  const usable = valid && (activationStatus === "not-required" || activationStatus === "activated");
  return {
    valid,
    finalized: true,
    activationStatus,
    usable,
    checks: {
      structure: true,
      version: true,
      "issuer-trust": true,
      "issuer-signature": true,
      "algorithm-policy": true,
      "recipient-acceptance": true,
      validity: true,
      audience: true,
      subject: true,
      constraints: true,
      seal: true,
      "finalization-attestation": true,
      activation: activationStatus === "not-required" ? "not-applicable" : activationStatus === "activated",
      revocation: "not-applicable",
      device: "not-applicable",
    },
    issues: [],
  };
}
