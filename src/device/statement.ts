import { MajikHash, MajikSignatureEnvelopeV2 } from "@majikah/majik-signature";
import { MajikLicenseInputError, MajikLicensePolicyError } from "../core/errors/index.js";
import type { DeterministicCborCodec } from "../core/cbor/types.js";
import { MJKLIC_V1_CBOR_OPTIONS } from "../core/cbor/types.js";
import { toCborValue } from "../core/cbor/value.js";
import { assertCanonicalTimestamp } from "../core/validation/guards.js";
import type { MajikLicense } from "../core/model/majik-license.js";
import type {
  DeviceProofChallengeV1,
  DeviceProofStatementV1,
  RegisteredDeviceKeyV1,
} from "../core/types/device.js";
import { toLicenseDigest } from "../core/utils/digests.js";
import { DeterministicCborV1PayloadCanonicalizer } from "../protocol/v1/canonical.js";

export interface BuildDeviceProofStatementV1Options {
  readonly license: MajikLicense;
  readonly challenge: DeviceProofChallengeV1;
  readonly device: RegisteredDeviceKeyV1;
  readonly subjectId: string;
  readonly audience: string;
  readonly provedAt: string;
  readonly cbor: DeterministicCborCodec;
}

/** Reconstruct the device statement from the immutable license and trusted registry record. */
export function buildDeviceProofStatementV1(
  options: BuildDeviceProofStatementV1Options,
): DeviceProofStatementV1 {
  const { license, challenge, device, subjectId, audience, provedAt, cbor } = options;
  if (!license || !license.isFinalized) {
    throw new MajikLicensePolicyError("A finalized license is required for a device proof");
  }
  if (license.payload.deviceBindingPolicy?.mode !== "registered-key") {
    throw new MajikLicensePolicyError("The signed license does not require registered-device proof");
  }
  if (!cbor || typeof cbor.encode !== "function") {
    throw new MajikLicenseInputError("A deterministic-CBOR codec is required");
  }
  if (typeof subjectId !== "string" || subjectId.length === 0 ||
      typeof audience !== "string" || audience.length === 0) {
    throw new MajikLicenseInputError("Subject ID and audience are required for a device proof");
  }
  if (
    !device ||
    device.subjectId !== subjectId ||
    typeof device.deviceId !== "string" ||
    device.deviceId.length === 0 ||
    typeof device.fingerprint !== "string" ||
    device.fingerprint.length === 0 ||
    typeof device.signerId !== "string" ||
    device.signerId.length === 0 ||
    device.status !== "active" ||
    !Array.isArray(device.requiredAlgorithms) ||
    device.requiredAlgorithms.length === 0 ||
    new Set(device.requiredAlgorithms).size !== device.requiredAlgorithms.length
  ) {
    throw new MajikLicensePolicyError("Trusted registered-device context is invalid");
  }
  if (license.payload.deviceBindingPolicy.allowedFingerprints !== undefined &&
      !license.payload.deviceBindingPolicy.allowedFingerprints.includes(device.fingerprint)) {
    throw new MajikLicensePolicyError("Registered device fingerprint is not allowed by the signed license policy");
  }
  if (!license.payload.subjects.some((subject) => subject.subjectId === subjectId)) {
    throw new MajikLicensePolicyError("Subject is not licensed by this document");
  }
  if (!license.payload.audience.includes(audience)) {
    throw new MajikLicensePolicyError("Audience is not granted by this license");
  }
  if (
    !challenge ||
    typeof challenge.challengeId !== "string" ||
    challenge.challengeId.length === 0 ||
    !(challenge.nonce instanceof Uint8Array) ||
    challenge.nonce.byteLength !== 32
  ) {
    throw new MajikLicenseInputError("Device proof challenge is malformed");
  }
  assertCanonicalTimestamp(challenge.issuedAt, "deviceProofChallenge.issuedAt");
  assertCanonicalTimestamp(challenge.expiresAt, "deviceProofChallenge.expiresAt");
  assertCanonicalTimestamp(provedAt, "deviceProof.provedAt");
  if (
    Date.parse(challenge.expiresAt) <= Date.parse(challenge.issuedAt) ||
    Date.parse(provedAt) < Date.parse(challenge.issuedAt) ||
    Date.parse(provedAt) >= Date.parse(challenge.expiresAt)
  ) {
    throw new MajikLicenseInputError("Device proof timestamps are outside the challenge window");
  }

  const envelope = MajikSignatureEnvelopeV2.fromJSON(license.document.proofs.signatureEnvelope);
  const issuerRecords = envelope.signatures.filter(
    (record) => record.signerId === license.payload.issuer.signerId,
  );
  if (issuerRecords.length !== 1) {
    throw new MajikLicensePolicyError("License must contain exactly one issuer signature record");
  }
  const issuerRecord = issuerRecords[0];
  if (!issuerRecord) throw new MajikLicensePolicyError("Issuer signature record is missing");
  const issuerAlgorithms = Array.from(issuerRecord.algorithms);
  if (issuerAlgorithms.length === 0 || new Set(issuerAlgorithms).size !== issuerAlgorithms.length) {
    throw new MajikLicensePolicyError("Issuer-required algorithm set is malformed");
  }

  const canonicalPayload = new DeterministicCborV1PayloadCanonicalizer(cbor).encode(license.payload);
  return Object.freeze({
    protocolVersion: 1,
    payloadSchemaVersion: 1,
    containerVersion: 1,
    purpose: "prove-license-device-session",
    licenseId: license.payload.licenseId,
    issuerId: license.payload.issuer.issuerId,
    issuerKeyId: license.payload.issuer.keyId,
    finalizedLicenseDigest: toLicenseDigest(MajikHash.digest(license.toBytes()).toJSON()),
    payloadDigest: toLicenseDigest(MajikHash.digest(canonicalPayload).toJSON()),
    audience,
    subjectId,
    deviceId: device.deviceId,
    deviceKeyFingerprint: device.fingerprint,
    requiredAlgorithms: Object.freeze(Array.from(device.requiredAlgorithms)),
    challengeId: challenge.challengeId,
    nonce: Uint8Array.from(challenge.nonce),
    challengeIssuedAt: challenge.issuedAt,
    challengeExpiresAt: challenge.expiresAt,
    provedAt,
  });
}

/** Encode a device statement using the deterministic MJKLIC V1 CBOR data model. */
export function encodeDeviceProofStatementV1(
  statement: DeviceProofStatementV1,
  cbor: DeterministicCborCodec,
): Uint8Array {
  if (!statement ||
      statement.protocolVersion !== 1 ||
      statement.payloadSchemaVersion !== 1 ||
      statement.containerVersion !== 1 ||
      statement.purpose !== "prove-license-device-session") {
    throw new MajikLicenseInputError("Device proof statement must identify MJKLIC V1");
  }
  const bytes = cbor.encode(
    toCborValue(statement, "deviceProofStatement"),
    MJKLIC_V1_CBOR_OPTIONS,
  );
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw new MajikLicenseInputError("Device statement did not encode to deterministic CBOR bytes");
  }
  return bytes.slice();
}
