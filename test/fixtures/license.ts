import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import type { DeterministicCborCodec } from "../../src/core/cbor/types.js";
import type { LicenseDocumentCodecs } from "../../src/factory/types.js";
import type { VerificationResult } from "../../src/core/types/result.js";
import type { ActivationStatus } from "../../src/core/types/activation.js";
import type { JsonObject } from "../../src/core/types/common.js";
import type { LicenseSubject } from "../../src/core/types/subject.js";
import { MajikSignatureRecordV2 } from "@majikah/majik-signature";
import { MajikLicenseV1WireMapper } from "../../src/protocol/v1/wire.js";
import { MajikSignatureV2CborWireCodec } from "../../src/adapters/majik-signature/v2-cbor-wire-codec.js";
import { toMajikSignatureRecordJsonObject } from "../../src/adapters/majik-signature/sdk-data.js";

export function createLicenseCodecs(): LicenseDocumentCodecs {
  const cbor: DeterministicCborCodec = {
    encode: () => new Uint8Array([0xa1, 0x01]),
    decode: () => createPendingWireDocument(),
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
  const subjects: LicenseSubject[] = acceptanceMode === "none"
    ? [{ subjectId: "subject-001" }]
    : [{
        subjectId: "subject-001",
        acceptanceKeyBindingFingerprint: "subject-key-fingerprint",
        keyBindings: [{
          fingerprint: "subject-key-fingerprint",
          keys: [{
            keyId: "ed25519",
            algorithmId: "classic:ed25519",
            encoding: "base64url",
            publicKey: "YWJj",
          }],
        }],
      }];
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
      subjects,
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
      signatureEnvelope: { version: 2 as const, alg: ["classic:ed25519"] as string[], signatures: [createFinalizationSignatureRecord()] },
    },
  };
}


/** Produce the binary CBOR-native form returned by the deterministic decoder. */
export function createPendingWireDocument() {
  const mapper = new MajikLicenseV1WireMapper(new MajikSignatureV2CborWireCodec());
  return mapper.documentToWire(createPendingDocument());
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function repeatedHex(byte: number, length: number): string {
  return byte.toString(16).padStart(2, "0").repeat(length);
}

function createFinalizationSignatureRecord(): JsonObject {
  return toMajikSignatureRecordJsonObject(MajikSignatureRecordV2.fromJSON({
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
  }).toJSON());
}

export function createFinalizedDocument(activationMode: "none" | "required" = "none") {
  const document = createPendingDocument("none", activationMode);
  return {
    ...document,
    proofs: {
      signatureEnvelope: { version: 2 as const, alg: ["classic:ed25519"] as string[], signatures: [createFinalizationSignatureRecord()] },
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
          requiredAlgorithms: ["classic:ed25519", "pq:ml-dsa-87"],
          finalizedAt: "2026-01-01T00:00:01.000Z",
        },
        issuerSignature: createFinalizationSignatureRecord(),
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
      extensions: "not-applicable",
    },
    issues: [],
  };
}
