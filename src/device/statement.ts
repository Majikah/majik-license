import { MajikHash } from "@majikah/majik-signature";
import { MajikLicenseInputError, MajikLicensePolicyError, MajikLicenseConfigurationError } from "../core/errors/index.js";
import type { DeterministicCborCodec } from "../core/cbor/types.js";
import { MJKLIC_V1_CBOR_OPTIONS } from "../core/cbor/types.js";
import { toCborValue } from "../core/cbor/value.js";
import { assertCanonicalTimestamp, cloneAndFreezeJsonObject } from "../core/validation/guards.js";
import type { MajikLicense } from "../core/model/majik-license.js";
import type { PublicKeyDescriptor } from "../core/types/key.js";
import {
  MAX_DEVICE_PROOF_CHALLENGE_AGE_SECONDS,
  type DeviceProofChallengeV1,
  type DeviceProofStatementV1,
  type DeviceProofV1,
  type RegisteredDeviceKeyV1,
} from "../core/types/device.js";
import { toLicenseDigest } from "../core/utils/digests.js";
import { DeterministicCborV1PayloadCanonicalizer, MJKLIC_V1_DEVICE_SESSION_DOMAIN } from "../protocol/v1/canonical.js";
import type { DeviceProofSigningProvider } from "./types.js";

/** Inputs used to bind a device-session proof to the finalized license and registered device-key record. */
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
    device.deviceId.length === 0 || device.deviceId.length > 256 ||
    typeof device.fingerprint !== "string" ||
    device.fingerprint.length === 0 || device.fingerprint.length > 256 ||
    typeof device.signerId !== "string" ||
    device.signerId.length === 0 || device.signerId.length > 256 ||
    device.status !== "active" ||
    device.revokedAt !== undefined ||
    !Array.isArray(device.requiredAlgorithms) ||
    device.requiredAlgorithms.length === 0 ||
    device.requiredAlgorithms.length > 32 ||
    new Set(device.requiredAlgorithms).size !== device.requiredAlgorithms.length ||
    !Array.isArray(device.keys) ||
    device.keys.length !== device.requiredAlgorithms.length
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
    challenge.challengeId.length > 256 ||
    !(challenge.nonce instanceof Uint8Array) ||
    challenge.nonce.byteLength !== 32
  ) {
    throw new MajikLicenseInputError("Device proof challenge is malformed");
  }
  assertCanonicalTimestamp(challenge.issuedAt, "deviceProofChallenge.issuedAt");
  assertCanonicalTimestamp(challenge.expiresAt, "deviceProofChallenge.expiresAt");
  assertCanonicalTimestamp(provedAt, "deviceProof.provedAt");
  assertCanonicalTimestamp(device.registeredAt, "registeredDeviceKey.registeredAt");
  const challengeIssuedAtMs = Date.parse(challenge.issuedAt);
  const challengeExpiresAtMs = Date.parse(challenge.expiresAt);
  const provedAtMs = Date.parse(provedAt);
  if (
    challengeExpiresAtMs <= challengeIssuedAtMs ||
    challengeExpiresAtMs - challengeIssuedAtMs > MAX_DEVICE_PROOF_CHALLENGE_AGE_SECONDS * 1_000 ||
    challengeIssuedAtMs < Date.parse(license.payload.validity.issuedAt) ||
    challengeIssuedAtMs < Date.parse(license.payload.validity.notBefore ?? license.payload.validity.issuedAt) ||
    challengeIssuedAtMs < Date.parse(device.registeredAt) ||
    (license.payload.validity.expiresAt !== undefined &&
      challengeExpiresAtMs > Date.parse(license.payload.validity.expiresAt)) ||
    provedAtMs < challengeIssuedAtMs ||
    provedAtMs >= challengeExpiresAtMs
  ) {
    throw new MajikLicenseInputError("Device proof timestamps are outside the challenge or license window");
  }
  const canonicalRequiredAlgorithms = [...device.requiredAlgorithms].sort();
  const descriptorAlgorithms = device.keys.map((key: PublicKeyDescriptor) => key.algorithmId).sort();
  if (
    descriptorAlgorithms.length !== canonicalRequiredAlgorithms.length ||
    descriptorAlgorithms.some((algorithm: string, index: number) => algorithm !== canonicalRequiredAlgorithms[index]) ||
    new Set(descriptorAlgorithms).size !== descriptorAlgorithms.length
  ) {
    throw new MajikLicensePolicyError("Registered device keys do not match the required algorithm set");
  }

  const canonicalPayload = new DeterministicCborV1PayloadCanonicalizer(cbor).encode(license.payload);
  const requiredAlgorithms = Object.freeze([...device.requiredAlgorithms].sort());
  const canonicalDeviceKeys = [...device.keys].sort((left: PublicKeyDescriptor, right: PublicKeyDescriptor) =>
    left.algorithmId < right.algorithmId ? -1 :
      left.algorithmId > right.algorithmId ? 1 : 0,
  );
  const deviceKeySetBytes = cbor.encode(
    toCborValue(canonicalDeviceKeys, "registeredDeviceKey.keys"),
    MJKLIC_V1_CBOR_OPTIONS,
  );
  if (!(deviceKeySetBytes instanceof Uint8Array) || deviceKeySetBytes.byteLength === 0) {
    throw new MajikLicenseInputError("Registered device key set did not encode to canonical CBOR bytes");
  }
  const deviceKeySetDigest = toLicenseDigest(MajikHash.digest(deviceKeySetBytes).toJSON());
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
    deviceSignerId: device.signerId,
    deviceKeySetDigest,
    deviceKeyFingerprint: device.fingerprint,
    requiredAlgorithms,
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


/** Signing inputs and local device capability used to create a detached proof for a registered-device challenge. */
export interface CreateDeviceProofV1Options extends BuildDeviceProofStatementV1Options {
  readonly signingProvider: DeviceProofSigningProvider;
  readonly allowExperimental?: boolean;
}

/**
 * Build and sign a detached device-session proof through a platform/local-key
 * provider. The provider receives the SDK-selected domain and exact registry
 * algorithm set; private key material never enters this helper.
 */
export async function createDeviceProofV1(
  options: CreateDeviceProofV1Options,
): Promise<DeviceProofV1> {
  if (!options.signingProvider || typeof options.signingProvider.signDetached !== "function") {
    throw new MajikLicenseConfigurationError(
      "Device proof creation requires a DeviceProofSigningProvider",
    );
  }
  const statement = buildDeviceProofStatementV1(options);
  const payload = encodeDeviceProofStatementV1(statement, options.cbor);
  const signature = await options.signingProvider.signDetached({
    payload,
    domain: MJKLIC_V1_DEVICE_SESSION_DOMAIN,
    requiredAlgorithms: statement.requiredAlgorithms,
    ...(options.allowExperimental === true ? { allowExperimental: true } : {}),
    timestamp: options.provedAt,
    validUntil: options.challenge.expiresAt,
  });
  const normalizedSignature = cloneAndFreezeJsonObject(
    signature,
    16,
    "deviceProof.signature",
  );
  return Object.freeze({
    challenge: Object.freeze({
      challengeId: options.challenge.challengeId,
      nonce: Uint8Array.from(options.challenge.nonce),
      issuedAt: options.challenge.issuedAt,
      expiresAt: options.challenge.expiresAt,
    }),
    provedAt: options.provedAt,
    signature: normalizedSignature,
  });
}
