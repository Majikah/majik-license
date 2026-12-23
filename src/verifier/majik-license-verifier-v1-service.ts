import {
  MajikHash,
  MajikSignatureEnvelopeV2,
  type ExpectedSignerV2,
} from "@majikah/majik-signature";
import {
  MajikLicenseConfigurationError,
  MajikLicenseError,
  MajikLicenseInputError,
  MajikLicensePolicyError,
  MajikLicenseVerificationError,
} from "../core/errors/index.js";
import { MajikLicense } from "../core/model/majik-license.js";
import type { VerificationOptions } from "../core/types/options.js";
import type {
  SubjectSessionChallengeV1,
  SubjectSessionChallengeConsumptionResult,
  SubjectSessionProofStateProvider,
} from "../core/types/subject-proof.js";
import {
  MAX_DEVICE_PROOF_CHALLENGE_AGE_SECONDS,
  type DeviceKeyRegistryProvider,
  type DeviceProofChallengeV1,
  type DeviceProofChallengeConsumptionResult,
  type DeviceProofStateProvider,
  type DeviceProofV1,
  type RegisteredDeviceKeyV1,
  type RequiredProofChallengesV1,
} from "../core/types/device.js";
import type {
  VerificationCheck,
  VerificationIssue,
  VerificationResult,
} from "../core/types/result.js";
import type {
  ActivationReceiptVerifier,
} from "../activation/types.js";
import type {
  IssuerTrustProvider,
  TrustedIssuerKey,
} from "../core/types/issuer.js";
import {
  DEFAULT_REVOCATION_STATUS_MAX_AGE_SECONDS,
  MAX_REVOCATION_STATUS_MAX_AGE_SECONDS,
  type RevocationProvider,
} from "../core/types/revocation.js";
import type {
  LicenseDigest,
  MajikSignatureEnvelopeV2Data,
  RecipientAcceptanceStatementV1,
} from "../core/types/proofs.js";
import type {
  PublicKeyDescriptor,
  SignerDescriptor,
  SubjectKeyBinding,
} from "../core/types/key.js";
import type { LicensePayloadV1 } from "../core/types/payload.js";
import type {
  CriticalExtensionEvaluator,
  CriticalExtensionEvaluationContext,
} from "../core/types/extensions.js";
import type { DeterministicCborCodec } from "../core/cbor/types.js";
import { toCborValue } from "../core/cbor/value.js";
import { MJKLIC_V1_CBOR_OPTIONS } from "../core/cbor/types.js";
import {
  assertCanonicalTimestamp,
  assertDenseArray,
  assertExactKeys,
  assertString,
  assertNoUndefinedFields,
  cloneAndFreezeJsonObject,
  assertPlainRecord,
  isJsonObjectValue,
} from "../core/validation/guards.js";
import { equalStringSets, hasUniqueStrings } from "../core/utils/collections.js";
import {
  buildSignerDescriptorFromBinding,
  buildSignerDescriptorFromTrustedKey,
  equalSignerSets,
  toExpectedSignerDescriptor,
} from "../core/utils/signers.js";
import { toLicenseDigest, equalLicenseDigests } from "../core/utils/digests.js";
import { compareNumericVersionStrings } from "../core/utils/versions.js";
import type { MajikLicenseFactory } from "../factory/majik-license-factory.js";
import type { MajikSignatureAdapter } from "../adapters/majik-signature/types.js";
import { MajikSignatureV2CborWireCodec } from "../adapters/majik-signature/v2-cbor-wire-codec.js";
import { toMajikKeyIds } from "../adapters/majik-signature/key-ids.js";
import { toMajikSignatureEnvelopeV2Data } from "../adapters/majik-signature/sdk-data.js";
import {
  DeterministicCborV1PayloadCanonicalizer,
  MJKLIC_V1_ACCEPTANCE_DOMAIN,
  MJKLIC_V1_FINALIZATION_DOMAIN,
  MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
  MJKLIC_V1_SUBJECT_SESSION_DOMAIN,
  MJKLIC_V1_DEVICE_SESSION_DOMAIN,
} from "../protocol/v1/canonical.js";
import {
  buildSubjectSessionProofStatement,
  encodeSubjectSessionProofStatement,
} from "../subject-proof/statement.js";
import {
  buildDeviceProofStatementV1,
  encodeDeviceProofStatementV1,
} from "../device/statement.js";
import type { LicenseVerificationInput, MajikLicenseVerifierPort } from "./types.js";

type CheckMap = Record<VerificationCheck, boolean | "not-applicable">;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readEnvelopeSealSignerId(envelope: MajikSignatureEnvelopeV2Data): string | undefined {
  const seal = envelope["seal"];
  if (!isRecord(seal)) return undefined;
  const signerId = seal["sealedBy"];
  return typeof signerId === "string" ? signerId : undefined;
}

const INITIAL_CHECKS: CheckMap = {
  structure: true,
  version: true,
  "issuer-trust": "not-applicable",
  "issuer-signature": "not-applicable",
  "algorithm-policy": "not-applicable",
  "recipient-acceptance": "not-applicable",
  validity: "not-applicable",
  audience: "not-applicable",
  subject: "not-applicable",
  constraints: "not-applicable",
  seal: "not-applicable",
  "finalization-attestation": "not-applicable",
  activation: "not-applicable",
  revocation: "not-applicable",
  device: "not-applicable",
  extensions: "not-applicable",
};

const sameStrings = (left: readonly string[], right: readonly string[]): boolean =>
  equalStringSets(left, right, { rejectDuplicates: true });
const sameSignerSets = equalSignerSets;
const toExpectedSigner = (descriptor: SignerDescriptor): ExpectedSignerV2 =>
  toExpectedSignerDescriptor(descriptor, toMajikKeyIds);

function descriptorFromTrustedKey(
  trusted: TrustedIssuerKey,
  algorithmIds: readonly string[],
): SignerDescriptor {
  const result = buildSignerDescriptorFromTrustedKey(trusted, algorithmIds);
  if (result.success) return result.descriptor;
  if (result.reason === "invalid-public-key") throw result.cause;
  if (result.reason === "missing-key-list") throw new Error("Trusted issuer has no public-key descriptors");
  if (result.reason === "algorithm-key-not-unique") {
    throw new Error("Trusted issuer must contain exactly one key for " + result.algorithmId);
  }
  throw new Error("Trusted issuer public-key descriptor is not canonical");
}

function descriptorFromBinding(
  binding: SubjectKeyBinding,
  algorithmIds: readonly string[],
): SignerDescriptor {
  const result = buildSignerDescriptorFromBinding(binding, algorithmIds);
  if (result.success) return result.descriptor;
  if (result.reason === "invalid-public-key") throw result.cause;
  if (result.reason === "algorithm-set-mismatch") {
    throw new Error("Subject acceptance-key binding does not contain the exact issuer algorithm set");
  }
  throw new Error("Subject acceptance-key binding does not contain the exact issuer algorithm set");
}

const digestBytes = (bytes: Uint8Array): LicenseDigest =>
  toLicenseDigest(MajikHash.digest(bytes).toJSON());
const sameDigest = equalLicenseDigests;

const compareVersions = compareNumericVersionStrings;

  /** Trusted infrastructure dependencies used by the V1 verifier, including issuer trust and optional runtime policy providers. */
export interface MajikLicenseVerifierV1ServiceOptions {
  readonly factory: MajikLicenseFactory;
  readonly cbor: DeterministicCborCodec;
  /** Public-key-only adapter. Trust keys are always resolved independently. */
  readonly signatureAdapter: MajikSignatureAdapter;
  readonly issuerTrustProvider: IssuerTrustProvider;
  readonly activationReceiptVerifier?: ActivationReceiptVerifier;
  readonly revocationProvider?: RevocationProvider;
  /** Trusted host evaluator for critical extension semantics; absence fails closed. */
  readonly criticalExtensionEvaluator?: CriticalExtensionEvaluator;
  readonly subjectSessionProofStateProvider?: SubjectSessionProofStateProvider;
  readonly deviceKeyRegistryProvider?: DeviceKeyRegistryProvider;
  readonly deviceProofStateProvider?: DeviceProofStateProvider;
  readonly allowExperimental?: boolean;
}

/**
 * Concrete V1 verifier. It authenticates the issuer before using any
 * subject-key material from the document, validates every signer record,
 * verifies the seal and detached finalization attestation, and only then
 * evaluates contextual policy and activation.
 */
export class MajikLicenseVerifierV1Service implements MajikLicenseVerifierPort {
  readonly #factory: MajikLicenseFactory;
  readonly #cbor: DeterministicCborCodec;
  readonly #signature: MajikSignatureAdapter;
  readonly #issuerTrust: IssuerTrustProvider;
  readonly #activationVerifier?: ActivationReceiptVerifier;
  readonly #revocationProvider?: RevocationProvider;
  readonly #criticalExtensionEvaluator?: CriticalExtensionEvaluator;
  readonly #subjectSessionProofState?: SubjectSessionProofStateProvider;
  readonly #deviceKeyRegistry?: DeviceKeyRegistryProvider;
  readonly #deviceProofState?: DeviceProofStateProvider;
  readonly #canonicalizer: DeterministicCborV1PayloadCanonicalizer;
  readonly #signatureWire: MajikSignatureV2CborWireCodec;
  readonly #allowExperimental: boolean;

  /** Trusted infrastructure dependencies used by the V1 verifier, including issuer trust and optional runtime policy providers. */
  constructor(options: MajikLicenseVerifierV1ServiceOptions) {
    if (!options?.factory || typeof options.factory.fromJSON !== "function" ||
        typeof options.factory.parseCBOR !== "function") {
      throw new MajikLicenseConfigurationError("MajikLicenseVerifierV1Service requires a MajikLicenseFactory");
    }
    if (!options.cbor || typeof options.cbor.encode !== "function") {
      throw new MajikLicenseConfigurationError("MajikLicenseVerifierV1Service requires deterministic CBOR");
    }
    if (!options.signatureAdapter ||
        typeof options.signatureAdapter.resolveAlgorithms !== "function" ||
        typeof options.signatureAdapter.verify !== "function" ||
        typeof options.signatureAdapter.verifySeal !== "function" ||
        typeof options.signatureAdapter.verifyDetached !== "function") {
      throw new MajikLicenseConfigurationError(
        "MajikLicenseVerifierV1Service requires signature, seal, and detached-record verification",
      );
    }
    if (!options.issuerTrustProvider ||
        typeof options.issuerTrustProvider.resolve !== "function") {
      throw new MajikLicenseConfigurationError(
        "MajikLicenseVerifierV1Service requires an independent IssuerTrustProvider",
      );
    }
    if (options.activationReceiptVerifier &&
        typeof options.activationReceiptVerifier.verify !== "function") {
      throw new MajikLicenseConfigurationError("ActivationReceiptVerifier is invalid");
    }
    if (options.revocationProvider && typeof options.revocationProvider.check !== "function") {
      throw new MajikLicenseConfigurationError("RevocationProvider is invalid");
    }
    if (options.criticalExtensionEvaluator && (
      typeof options.criticalExtensionEvaluator.supports !== "function" ||
      typeof options.criticalExtensionEvaluator.evaluate !== "function"
    )) {
      throw new MajikLicenseConfigurationError("CriticalExtensionEvaluator must implement supports() and evaluate()");
    }
    if (options.subjectSessionProofStateProvider && (
      typeof options.subjectSessionProofStateProvider.issueChallenge !== "function" ||
      typeof options.subjectSessionProofStateProvider.consumeChallenge !== "function"
    )) {
      throw new MajikLicenseConfigurationError(
        "SubjectSessionProofStateProvider must implement issueChallenge() and consumeChallenge()",
      );
    }
    if (options.deviceKeyRegistryProvider &&
        typeof options.deviceKeyRegistryProvider.resolveRegisteredDevice !== "function") {
      throw new MajikLicenseConfigurationError(
        "DeviceKeyRegistryProvider must implement resolveRegisteredDevice()",
      );
    }
    if (options.deviceProofStateProvider && (
      typeof options.deviceProofStateProvider.issueChallenge !== "function" ||
      typeof options.deviceProofStateProvider.consumeChallenge !== "function"
    )) {
      throw new MajikLicenseConfigurationError(
        "DeviceProofStateProvider must implement issueChallenge() and consumeChallenge()",
      );
    }

    this.#factory = options.factory;
    this.#cbor = options.cbor;
    this.#signature = options.signatureAdapter;
    this.#issuerTrust = options.issuerTrustProvider;
    this.#activationVerifier = options.activationReceiptVerifier;
    this.#revocationProvider = options.revocationProvider;
    this.#criticalExtensionEvaluator = options.criticalExtensionEvaluator;
    this.#subjectSessionProofState = options.subjectSessionProofStateProvider;
    this.#deviceKeyRegistry = options.deviceKeyRegistryProvider;
    this.#deviceProofState = options.deviceProofStateProvider;
    this.#canonicalizer = new DeterministicCborV1PayloadCanonicalizer(options.cbor);
    this.#signatureWire = new MajikSignatureV2CborWireCodec();
    this.#allowExperimental = options.allowExperimental === true;
    Object.freeze(this);
  }

  /** Issue a fresh challenge bound to a finalized license and authenticated subject session. */
  async createSubjectSessionChallenge(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<SubjectSessionChallengeV1> {
    const license = this.#parseChallengeLicense(input, "subject session");
    if (license.payload.subjectProofPolicy?.mode !== "session") {
      throw new MajikLicensePolicyError(
        "Only a finalized license with subjectProofPolicy session may issue a session challenge",
      );
    }
    if (license.payload.deviceBindingPolicy?.mode === "registered-key") {
      throw new MajikLicensePolicyError(
        "This license also requires device proof; use createRequiredProofChallenges() to prepare both challenges",
      );
    }
    const challenges = await this.#prepareRequiredProofChallenges(input, options, true, false);
    if (!challenges.subjectSessionChallenge) {
      throw new MajikLicenseConfigurationError("Subject session challenge preparation returned no challenge");
    }
    return challenges.subjectSessionChallenge;
  }

  /** Issue a fresh challenge bound to a registered device key and the requested license context. */
  async createDeviceProofChallenge(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<DeviceProofChallengeV1> {
    const license = this.#parseChallengeLicense(input, "device");
    if (license.payload.deviceBindingPolicy?.mode !== "registered-key") {
      throw new MajikLicensePolicyError(
        "Only a finalized license with deviceBindingPolicy registered-key may issue a device challenge",
      );
    }
    if (license.payload.subjectProofPolicy?.mode === "session") {
      throw new MajikLicensePolicyError(
        "This license also requires subject session proof; use createRequiredProofChallenges() to prepare both challenges",
      );
    }
    const challenges = await this.#prepareRequiredProofChallenges(input, options, false, true);
    if (!challenges.deviceChallenge) {
      throw new MajikLicenseConfigurationError("Device challenge preparation returned no challenge");
    }
    return challenges.deviceChallenge;
  }

  /** Prepare every subject-session and device challenge required by the signed license policy. */
  async createRequiredProofChallenges(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<RequiredProofChallengesV1> {
    return this.#prepareRequiredProofChallenges(input, options, true, true);
  }

  #parseChallengeLicense(input: LicenseVerificationInput, purpose: string): MajikLicense {
    try {
      const license = input instanceof MajikLicense
        ? input
        : input instanceof Uint8Array
          ? this.#factory.parseCBOR(input)
          : this.#factory.fromJSON(input);
      if (!license.isFinalized) {
        throw new MajikLicensePolicyError("A finalized license is required to prepare a proof challenge");
      }
      return license;
    } catch (error) {
      if (error instanceof MajikLicenseError) throw error;
      throw new MajikLicenseInputError(
        "Unable to parse license for " + purpose + " proof challenge",
        { cause: error },
      );
    }
  }

  async #prepareRequiredProofChallenges(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
    allowMissingSubjectSessionProof: boolean,
    allowMissingDeviceProof: boolean,
  ): Promise<RequiredProofChallengesV1> {
    const runtimeOptions = options as VerificationOptions;
    if (!options || !options.subjectId || !options.audience) {
      throw new MajikLicenseInputError(
        "Proof challenge preparation requires an authenticated subject ID and one requested audience",
      );
    }
    if (runtimeOptions.subjectSessionProof !== undefined || runtimeOptions.deviceProof !== undefined) {
      throw new MajikLicenseInputError("Proof evidence must not be supplied when preparing its challenge");
    }

    const now = options.now ?? new Date().toISOString();
    assertCanonicalTimestamp(now, "verification.now");
    const verification = await this.#verifyDetailed(
      input,
      { ...options, now },
      allowMissingSubjectSessionProof,
      allowMissingDeviceProof,
    );
    if (!verification.usable) {
      throw new MajikLicenseVerificationError(verification);
    }

    const license = this.#parseChallengeLicense(input, "required proof");
    const needsSubjectSession = license.payload.subjectProofPolicy?.mode === "session";
    const needsDevice = license.payload.deviceBindingPolicy?.mode === "registered-key";
    if (!needsSubjectSession && !needsDevice) {
      throw new MajikLicensePolicyError("The signed license does not require an online subject or device proof");
    }

    let subjectSessionChallenge: SubjectSessionChallengeV1 | undefined;
    let deviceChallenge: DeviceProofChallengeV1 | undefined;
    if (needsSubjectSession) {
      subjectSessionChallenge = await this.#issueSubjectSessionChallenge(
        license,
        options.subjectId,
        options.audience,
        now,
      );
    }
    if (needsDevice) {
      if (!options.deviceKeyFingerprint) {
        throw new MajikLicenseInputError(
          "Device challenge preparation requires the authenticated current device fingerprint",
        );
      }
      const resolution = await this.#resolveRegisteredDevice(
        license,
        options.subjectId,
        options.audience,
        options.deviceKeyFingerprint,
        now,
      );
      if (!resolution.success) {
        throw new MajikLicensePolicyError(
          "Unable to resolve an eligible registered device: " + resolution.code,
        );
      }
      deviceChallenge = await this.#issueDeviceChallenge(
        license,
        options.subjectId,
        options.audience,
        now,
        resolution.device,
      );
    }

    return Object.freeze({
      ...(subjectSessionChallenge ? { subjectSessionChallenge } : {}),
      ...(deviceChallenge ? { deviceChallenge } : {}),
    });
  }

  async #issueSubjectSessionChallenge(
    license: MajikLicense,
    subjectId: string,
    audience: string,
    now: string,
  ): Promise<SubjectSessionChallengeV1> {
    if (!this.#subjectSessionProofState) {
      throw new MajikLicenseConfigurationError(
        "Subject session proof requires a configured durable SubjectSessionProofStateProvider",
      );
    }
    const proofPolicy = license.payload.subjectProofPolicy;
    if (proofPolicy?.mode !== "session") {
      throw new MajikLicensePolicyError("Subject session proof is not required by this license");
    }
    const subject = license.payload.subjects.find((candidate) => candidate.subjectId === subjectId);
    const bindings = subject?.keyBindings ?? [];
    if (!subject || bindings.length !== 1 || !bindings[0]) {
      throw new MajikLicensePolicyError("Session proof requires exactly one issuer-authenticated subject key binding");
    }
    const envelope = MajikSignatureEnvelopeV2.fromJSON(license.document.proofs.signatureEnvelope);
    const issuerRecords = envelope.signatures.filter(
      (record) => record.signerId === license.payload.issuer.signerId,
    );
    if (issuerRecords.length !== 1 || !issuerRecords[0]) {
      throw new MajikLicensePolicyError("License must contain exactly one issuer signature record");
    }
    const requiredAlgorithms = Object.freeze(Array.from(issuerRecords[0].algorithms));
    if (requiredAlgorithms.length === 0 || !hasUniqueStrings(requiredAlgorithms)) {
      throw new MajikLicensePolicyError("Issuer-required algorithm set is malformed");
    }
    const request = {
      licenseId: license.payload.licenseId,
      finalizedLicenseDigest: digestBytes(license.toBytes()),
      payloadDigest: digestBytes(this.#canonicalizer.encode(license.payload)),
      issuerId: license.payload.issuer.issuerId,
      issuerKeyId: license.payload.issuer.keyId,
      subjectId,
      audience,
      subjectKeyFingerprint: bindings[0].fingerprint,
      requiredAlgorithms,
      maxAgeSeconds: proofPolicy.maxAgeSeconds,
      now,
    } as const;

    let challenge: SubjectSessionChallengeV1;
    try {
      challenge = await this.#subjectSessionProofState.issueChallenge(request);
    } catch (error) {
      throw new MajikLicenseConfigurationError(
        "Unable to issue a subject session challenge from the configured state provider",
        { cause: error },
      );
    }
    try {
      const record = assertPlainRecord(challenge, "subjectSessionChallenge");
      assertExactKeys(record, ["challengeId", "nonce", "issuedAt", "expiresAt"], "subjectSessionChallenge");
      assertNoUndefinedFields(record, "subjectSessionChallenge");
      if (typeof challenge.challengeId !== "string" ||
          challenge.challengeId.trim().length === 0 ||
          challenge.challengeId.length > 256 ||
          !(challenge.nonce instanceof Uint8Array) ||
          challenge.nonce.byteLength !== 32) {
        throw new Error("Challenge ID or nonce is malformed");
      }
      assertCanonicalTimestamp(challenge.issuedAt, "subjectSessionChallenge.issuedAt");
      assertCanonicalTimestamp(challenge.expiresAt, "subjectSessionChallenge.expiresAt");
      const issuedAtMs = Date.parse(challenge.issuedAt);
      const expiresAtMs = Date.parse(challenge.expiresAt);
      const nowMs = Date.parse(now);
      const maxAgeMs = proofPolicy.maxAgeSeconds * 1_000;
      const notBeforeMs = Date.parse(license.payload.validity.notBefore ?? license.payload.validity.issuedAt);
      const licenseExpiryMs = license.payload.validity.expiresAt === undefined
        ? undefined
        : Date.parse(license.payload.validity.expiresAt);
      if (
        issuedAtMs < Date.parse(license.payload.validity.issuedAt) ||
        issuedAtMs < notBeforeMs ||
        issuedAtMs > nowMs ||
        expiresAtMs <= nowMs ||
        expiresAtMs <= issuedAtMs ||
        expiresAtMs - issuedAtMs > maxAgeMs ||
        (licenseExpiryMs !== undefined && expiresAtMs > licenseExpiryMs)
      ) {
        throw new Error("Challenge timestamps exceed the signed session or license validity policy");
      }
    } catch (error) {
      throw new MajikLicenseConfigurationError(
        "Subject session state provider returned an invalid challenge",
        { cause: error },
      );
    }
    return Object.freeze({
      challengeId: challenge.challengeId,
      nonce: Uint8Array.from(challenge.nonce),
      issuedAt: challenge.issuedAt,
      expiresAt: challenge.expiresAt,
    });
  }

  async #resolveRegisteredDevice(
    license: MajikLicense,
    subjectId: string,
    audience: string,
    deviceKeyFingerprint: string,
    now: string,
  ): Promise<
    | { readonly success: true; readonly device: RegisteredDeviceKeyV1; readonly signer: SignerDescriptor }
    | { readonly success: false; readonly code: string }
  > {
    if (!this.#deviceKeyRegistry) return { success: false, code: "DEVICE_REGISTRY_UNAVAILABLE" };
    const policy = license.payload.deviceBindingPolicy;
    if (policy?.mode !== "registered-key") return { success: false, code: "DEVICE_POLICY_NOT_REQUIRED" };
    if (policy.allowedFingerprints !== undefined &&
        !policy.allowedFingerprints.includes(deviceKeyFingerprint)) {
      return { success: false, code: "DEVICE_FINGERPRINT_NOT_ALLOWED" };
    }

    let device: RegisteredDeviceKeyV1 | undefined;
    try {
      device = await this.#deviceKeyRegistry.resolveRegisteredDevice({
        subjectId,
        deviceKeyFingerprint,
        issuerId: license.payload.issuer.issuerId,
        licenseId: license.payload.licenseId,
        audience,
        now,
      });
    } catch {
      return { success: false, code: "DEVICE_REGISTRY_UNAVAILABLE" };
    }
    if (!device) return { success: false, code: "DEVICE_REGISTRATION_NOT_FOUND" };

    try {
      const record = assertPlainRecord(device, "registeredDeviceKey");
      assertExactKeys(
        record,
        ["deviceId", "subjectId", "fingerprint", "signerId", "keys", "requiredAlgorithms", "status", "registeredAt", "revokedAt"],
        "registeredDeviceKey",
      );
      assertNoUndefinedFields(record, "registeredDeviceKey");
      if (
        device.subjectId !== subjectId ||
        device.fingerprint !== deviceKeyFingerprint ||
        typeof device.fingerprint !== "string" ||
        device.fingerprint.length === 0 ||
        device.fingerprint.length > 256 ||
        typeof device.deviceId !== "string" ||
        device.deviceId.trim().length === 0 ||
        device.deviceId.length > 256 ||
        typeof device.signerId !== "string" ||
        device.signerId.trim().length === 0 ||
        device.signerId.length > 256 ||
        device.status !== "active" ||
        !Array.isArray(device.keys) ||
        !Array.isArray(device.requiredAlgorithms)
      ) {
        return { success: false, code: device.status === "revoked" ? "DEVICE_KEY_REVOKED" :
          device.status === "retired" ? "DEVICE_KEY_RETIRED" : "DEVICE_REGISTRATION_INVALID" };
      }
      assertCanonicalTimestamp(device.registeredAt, "registeredDeviceKey.registeredAt");
      if (Date.parse(device.registeredAt) > Date.parse(now)) {
        return { success: false, code: "DEVICE_REGISTRATION_INVALID" };
      }
      if (device.revokedAt !== undefined) {
        assertCanonicalTimestamp(device.revokedAt, "registeredDeviceKey.revokedAt");
        return { success: false, code: "DEVICE_KEY_REVOKED" };
      }
      assertDenseArray<RegisteredDeviceKeyV1["requiredAlgorithms"][number]>(device.requiredAlgorithms, "registeredDeviceKey.requiredAlgorithms", 32, 1);
      assertDenseArray<PublicKeyDescriptor>(device.keys, "registeredDeviceKey.keys", 32, 1);
      for (const [index, algorithm] of device.requiredAlgorithms.entries()) {
        assertString(algorithm, "registeredDeviceKey.requiredAlgorithms[" + index + "]", 128);
      }
      for (const [index, key] of device.keys.entries()) {
        const keyRecord = assertPlainRecord(key, "registeredDeviceKey.keys[" + index + "]");
        assertExactKeys(keyRecord, ["keyId", "algorithmId", "encoding", "publicKey"], "registeredDeviceKey.keys[" + index + "]");
        assertNoUndefinedFields(keyRecord, "registeredDeviceKey.keys[" + index + "]");
        assertString(key.keyId, "registeredDeviceKey.keys[" + index + "].keyId", 256);
        assertString(key.algorithmId, "registeredDeviceKey.keys[" + index + "].algorithmId", 128);
        assertString(key.encoding, "registeredDeviceKey.keys[" + index + "].encoding", 32);
        assertString(key.publicKey, "registeredDeviceKey.keys[" + index + "].publicKey", 16_384);
        if (key.encoding !== "base64url") {
          return { success: false, code: "DEVICE_REGISTRATION_INVALID" };
        }
      }
      const requiredAlgorithms = [...device.requiredAlgorithms].sort();
      const sortedKeys = [...device.keys].sort((left, right) =>
        left.algorithmId < right.algorithmId ? -1 : left.algorithmId > right.algorithmId ? 1 : 0,
      );
      if (
        sortedKeys.length !== requiredAlgorithms.length ||
        !hasUniqueStrings(requiredAlgorithms) ||
        !sameStrings(
          sortedKeys.map((key) => key.algorithmId),
          requiredAlgorithms,
        )
      ) {
        return { success: false, code: "DEVICE_ALGORITHM_SET_INVALID" };
      }
      const resolved = this.#signature.resolveAlgorithms({
        requested: requiredAlgorithms,
        allowExperimental: this.#allowExperimental,
      });
      if (!sameStrings(resolved.algorithmIds, requiredAlgorithms)) {
        return { success: false, code: "DEVICE_ALGORITHM_SET_INVALID" };
      }
      const canonicalDevice = {
        ...device,
        keys: sortedKeys,
        requiredAlgorithms,
      };
      const descriptorResult = buildSignerDescriptorFromTrustedKey(canonicalDevice, requiredAlgorithms);
      if (!descriptorResult.success) {
        return { success: false, code: "DEVICE_REGISTRATION_INVALID" };
      }
      return {
        success: true,
        device: Object.freeze({
          ...canonicalDevice,
          keys: Object.freeze(sortedKeys.map((key) => Object.freeze({ ...key }))),
          requiredAlgorithms: Object.freeze(requiredAlgorithms),
        }),
        signer: descriptorResult.descriptor,
      };
    } catch {
      return { success: false, code: "DEVICE_REGISTRATION_INVALID" };
    }
  }

  async #issueDeviceChallenge(
    license: MajikLicense,
    subjectId: string,
    audience: string,
    now: string,
    device: RegisteredDeviceKeyV1,
  ): Promise<DeviceProofChallengeV1> {
    if (!this.#deviceProofState) {
      throw new MajikLicenseConfigurationError(
        "Device proof requires a configured durable DeviceProofStateProvider",
      );
    }
    const request = {
      licenseId: license.payload.licenseId,
      finalizedLicenseDigest: digestBytes(license.toBytes()),
      payloadDigest: digestBytes(this.#canonicalizer.encode(license.payload)),
      issuerId: license.payload.issuer.issuerId,
      issuerKeyId: license.payload.issuer.keyId,
      subjectId,
      audience,
      deviceId: device.deviceId,
      deviceSignerId: device.signerId,
      deviceKeySetDigest: this.#deviceKeySetDigest(device),
      deviceKeyFingerprint: device.fingerprint,
      requiredAlgorithms: Object.freeze(Array.from(device.requiredAlgorithms)),
      now,
    } as const;
    let challenge: DeviceProofChallengeV1;
    try {
      challenge = await this.#deviceProofState.issueChallenge(request);
    } catch (error) {
      throw new MajikLicenseConfigurationError(
        "Unable to issue a device challenge from the configured state provider",
        { cause: error },
      );
    }
    try {
      const record = assertPlainRecord(challenge, "deviceProofChallenge");
      assertExactKeys(record, ["challengeId", "nonce", "issuedAt", "expiresAt"], "deviceProofChallenge");
      assertNoUndefinedFields(record, "deviceProofChallenge");
      if (
        typeof challenge.challengeId !== "string" ||
        challenge.challengeId.trim().length === 0 ||
        challenge.challengeId.length > 256 ||
        !(challenge.nonce instanceof Uint8Array) ||
        challenge.nonce.byteLength !== 32
      ) {
        throw new Error("Challenge ID or nonce is malformed");
      }
      assertCanonicalTimestamp(challenge.issuedAt, "deviceProofChallenge.issuedAt");
      assertCanonicalTimestamp(challenge.expiresAt, "deviceProofChallenge.expiresAt");
      const issuedAtMs = Date.parse(challenge.issuedAt);
      const expiresAtMs = Date.parse(challenge.expiresAt);
      const nowMs = Date.parse(now);
      const notBeforeMs = Date.parse(license.payload.validity.notBefore ?? license.payload.validity.issuedAt);
      const licenseExpiryMs = license.payload.validity.expiresAt === undefined
        ? undefined
        : Date.parse(license.payload.validity.expiresAt);
      if (
        issuedAtMs < Date.parse(license.payload.validity.issuedAt) ||
        issuedAtMs < notBeforeMs ||
        issuedAtMs < Date.parse(device.registeredAt) ||
        issuedAtMs > nowMs ||
        expiresAtMs <= nowMs ||
        expiresAtMs <= issuedAtMs ||
        expiresAtMs - issuedAtMs > MAX_DEVICE_PROOF_CHALLENGE_AGE_SECONDS * 1_000 ||
        (licenseExpiryMs !== undefined && expiresAtMs > licenseExpiryMs)
      ) {
        throw new Error("Challenge timestamps exceed the V1 device or license validity policy");
      }
    } catch (error) {
      throw new MajikLicenseConfigurationError(
        "Device proof state provider returned an invalid challenge",
        { cause: error },
      );
    }
    return Object.freeze({
      challengeId: challenge.challengeId,
      nonce: Uint8Array.from(challenge.nonce),
      issuedAt: challenge.issuedAt,
      expiresAt: challenge.expiresAt,
    });
  }

  verifyDetailed(
    input: LicenseVerificationInput,
    options: VerificationOptions = {},
  ): Promise<VerificationResult> {
    return this.#verifyDetailed(input, options, false, false);
  }

  async #verifyDetailed(
    input: LicenseVerificationInput,
    options: VerificationOptions,
    allowMissingSubjectSessionProof: boolean,
    allowMissingDeviceProof: boolean,
  ): Promise<VerificationResult> {
    const checks: CheckMap = { ...INITIAL_CHECKS };
    const issues: VerificationIssue[] = [];
    const addIssue = (
      check: VerificationCheck,
      code: string,
      message: string,
    ): void => {
      checks[check] = false;
      issues.push(Object.freeze({ code, message, check }));
    };
    const finish = (
      finalized: boolean,
      activationStatus: VerificationResult["activationStatus"],
    ): VerificationResult => {
      const valid = issues.every((issue) => issue.check === "activation");
      const activationPasses = activationStatus === "not-required" || activationStatus === "activated";
      const usable = valid && finalized && activationPasses &&
        checks.device !== false && checks.revocation !== false;
      return Object.freeze({
        valid,
        finalized,
        activationStatus,
        usable,
        checks: Object.freeze({ ...checks }),
        issues: Object.freeze([...issues]),
      });
    };

    let license: MajikLicense;
    try {
      if (input instanceof MajikLicense) license = input;
      else if (input instanceof Uint8Array) license = this.#factory.parseCBOR(input);
      else license = this.#factory.fromJSON(input);
    } catch (error) {
      addIssue(
        "structure",
        error instanceof MajikLicenseError ? error.code : "DOCUMENT_INVALID",
        error instanceof Error ? error.message : "Unable to parse MJKLIC V1 document",
      );
      checks.version = false;
      return finish(false, "invalid");
    }

    const payload = license.payload;
    const finalized = license.isFinalized;
    const activationRequired = payload.activationPolicy.mode === "required";
    const pendingActivationStatus = activationRequired ? "required" as const : "not-required" as const;

    if (!finalized) {
      checks.seal = false;
      checks["finalization-attestation"] = false;
      addIssue(
        "finalization-attestation",
        "LICENSE_PENDING",
        "An unfinalized pending license is never usable.",
      );
      return finish(false, pendingActivationStatus);
    }

    let now: string;
    try {
      now = options.now ?? new Date().toISOString();
      assertCanonicalTimestamp(now, "verification.now");
    } catch {
      addIssue("validity", "VERIFICATION_TIME_INVALID", "Verification time must be a canonical ISO-8601 UTC timestamp.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    const nowMs = Date.parse(now);
    const issuedAtMs = Date.parse(payload.validity.issuedAt);
    const notBeforeValue = payload.validity.notBefore ?? payload.validity.issuedAt;
    const notBeforeMs = Date.parse(notBeforeValue);
    const expiresAtMs = payload.validity.expiresAt === undefined
      ? undefined
      : Date.parse(payload.validity.expiresAt);

    try {
      assertCanonicalTimestamp(payload.validity.issuedAt, "payload.validity.issuedAt");
      if (payload.validity.notBefore !== undefined) {
        assertCanonicalTimestamp(payload.validity.notBefore, "payload.validity.notBefore");
      }
      if (payload.validity.expiresAt !== undefined) {
        assertCanonicalTimestamp(payload.validity.expiresAt, "payload.validity.expiresAt");
      }
    } catch {
      addIssue("validity", "LICENSE_VALIDITY_INVALID", "License validity timestamps are malformed.");
    }
    if (issuedAtMs > nowMs) {
      addIssue("validity", "LICENSE_NOT_YET_ISSUED", "License issuance time is in the future.");
    }
    if (notBeforeMs > nowMs) {
      addIssue("validity", "LICENSE_NOT_YET_VALID", "License is not yet within its validity window.");
    }
    if (expiresAtMs !== undefined && nowMs >= expiresAtMs) {
      addIssue("validity", "LICENSE_EXPIRED", "License has expired.");
    }
    if (checks.validity !== false) checks.validity = true;

    if (options.audience !== undefined) {
      if (payload.audience.includes(options.audience)) checks.audience = true;
      else addIssue("audience", "AUDIENCE_MISMATCH", "License is not issued for the requested application audience.");
    }
    if (options.subjectId !== undefined) {
      if (payload.subjects.some((subject) => subject.subjectId === options.subjectId)) checks.subject = true;
      else addIssue("subject", "SUBJECT_NOT_LICENSED", "The requested subject is not present in this license.");
    }

    let trusted: TrustedIssuerKey | undefined;
    try {
      trusted = await this.#issuerTrust.resolve(payload.issuer.issuerId, payload.issuer.keyId);
    } catch {
      addIssue("issuer-trust", "ISSUER_TRUST_UNAVAILABLE", "Unable to resolve issuer trust from the configured trust provider.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    if (!trusted) {
      addIssue("issuer-trust", "ISSUER_NOT_TRUSTED", "The license issuer key is not present in the configured trust store.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    if (
      trusted.issuerId !== payload.issuer.issuerId ||
      trusted.keyId !== payload.issuer.keyId ||
      trusted.signerId !== payload.issuer.signerId
    ) {
      addIssue("issuer-trust", "ISSUER_DESCRIPTOR_MISMATCH", "License issuer identity does not match the independently trusted issuer key.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    if (trusted.status === "revoked") {
      addIssue("issuer-trust", "ISSUER_KEY_REVOKED", "The issuer signing key is revoked.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    if (trusted.status !== "active" && trusted.status !== "retired") {
      addIssue("issuer-trust", "ISSUER_KEY_NOT_TRUSTED", "The issuer signing key is not trusted.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    try {
      if (trusted.notBefore !== undefined) {
        assertCanonicalTimestamp(trusted.notBefore, "trustedIssuer.notBefore");
        if (issuedAtMs < Date.parse(trusted.notBefore)) {
          throw new Error("Issuer key was not valid at the license issuance time");
        }
      }
      if (trusted.expiresAt !== undefined) {
        assertCanonicalTimestamp(trusted.expiresAt, "trustedIssuer.expiresAt");
        if (issuedAtMs >= Date.parse(trusted.expiresAt)) {
          throw new Error("Issuer key had expired at the license issuance time");
        }
      }
    } catch (error) {
      addIssue("issuer-trust", "ISSUER_KEY_VALIDITY", error instanceof Error ? error.message : "Issuer key validity check failed.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    checks["issuer-trust"] = true;

    let envelope: MajikSignatureEnvelopeV2;
    try {
      envelope = MajikSignatureEnvelopeV2.fromJSON(license.document.proofs.signatureEnvelope);
    } catch {
      // V2 parsing rejects sealer/issuer mismatches before the dedicated seal check can run.
      const recordedSealer = readEnvelopeSealSignerId(license.document.proofs.signatureEnvelope);
      if (recordedSealer !== undefined && recordedSealer !== trusted.signerId) {
        addIssue("seal", "ENVELOPE_SEAL_INVALID", "Finalized license seal is not attributed to the independently trusted issuer.");
      } else {
        addIssue("algorithm-policy", "SIGNATURE_ENVELOPE_INVALID", "Majik Signature V2 envelope is malformed.");
      }
      return finish(true, activationRequired ? "required" : "not-required");
    }
    const envelopeData = toMajikSignatureEnvelopeV2Data(envelope.toJSON());
    const policy = envelope.policy;
    if (!policy || policy.version !== 1 ||
        policy.signers.mode !== "allowlist" ||
        policy.algorithms.mode !== "issuer" ||
        policy.issuerSignerId !== trusted.signerId) {
      addIssue("algorithm-policy", "SIGNATURE_POLICY_INVALID", "Envelope does not contain the required issuer-authenticated V2 policy.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    if (!envelope.verifyPolicyIntegrity().valid) {
      addIssue("algorithm-policy", "SIGNATURE_POLICY_INTEGRITY", "V2 envelope policy integrity verification failed.");
      return finish(true, activationRequired ? "required" : "not-required");
    }

    const trustedSignerId = trusted.signerId;
    const issuerRecords = envelope.signatures.filter((record) => record.signerId === trustedSignerId);
    if (issuerRecords.length !== 1) {
      addIssue("issuer-signature", "ISSUER_SIGNATURE_COUNT", "Envelope must contain exactly one issuer signature record.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    const issuerRecord = issuerRecords[0];
    if (!issuerRecord) {
      addIssue("issuer-signature", "ISSUER_SIGNATURE_COUNT", "Envelope must contain exactly one issuer signature record.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    const suppliedAlgorithms = Array.from(issuerRecord.algorithms);
    let algorithmIds: readonly string[];
    try {
      const resolved = this.#signature.resolveAlgorithms({
        requested: suppliedAlgorithms,
        allowExperimental: this.#allowExperimental,
      });
      algorithmIds = Array.from(resolved.algorithmIds);
      if (!sameStrings(suppliedAlgorithms, algorithmIds)) {
        throw new Error("Issuer algorithm set is duplicated, unsupported, or non-canonical");
      }
      if (issuerRecord.toJSON().validUntil !== payload.validity.expiresAt) {
        throw new Error("Issuer signature validUntil does not match payload validity.expiresAt");
      }
    } catch (error) {
      addIssue("algorithm-policy", "ISSUER_ALGORITHM_POLICY", error instanceof Error ? error.message : "Issuer algorithm policy is invalid.");
      return finish(true, activationRequired ? "required" : "not-required");
    }

    let issuerDescriptor: SignerDescriptor;
    let signerDescriptors: SignerDescriptor[];
    try {
      issuerDescriptor = descriptorFromTrustedKey(trusted, algorithmIds);
      signerDescriptors = [issuerDescriptor];
      if (payload.acceptancePolicy.mode !== "none") {
        for (const subject of payload.subjects) {
          const fingerprint = subject.acceptanceKeyBindingFingerprint;
          if (!fingerprint) throw new Error("Subject " + subject.subjectId + " has no designated acceptance key");
          const matches = subject.keyBindings?.filter((binding) => binding.fingerprint === fingerprint) ?? [];
          if (matches.length !== 1) throw new Error("Subject " + subject.subjectId + " acceptance-key binding is missing or ambiguous");
          const binding = matches[0];
          if (!binding) throw new Error("Subject " + subject.subjectId + " acceptance-key binding is missing");
          signerDescriptors.push(descriptorFromBinding(binding, algorithmIds));
        }
      }
      if (!hasUniqueStrings(signerDescriptors.map((item) => item.signerId))) {
        throw new Error("Issuer and subject signer fingerprints must be unique");
      }
      if (!sameSignerSets(
        policy.signers.allowedSigners,
        signerDescriptors.map(toExpectedSigner),
      )) {
        throw new Error("V2 signer allowlist does not match the trusted issuer and issuer-signed subject key bindings");
      }
    } catch (error) {
      addIssue("algorithm-policy", "SIGNER_ALLOWLIST_INVALID", error instanceof Error ? error.message : "Signer allowlist is invalid.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    checks["algorithm-policy"] = true;

    let canonicalPayload: Uint8Array;
    try {
      canonicalPayload = this.#canonicalizer.encode(payload);
    } catch {
      addIssue("issuer-signature", "PAYLOAD_CANONICALIZATION_FAILED", "Unable to canonicalize the issuer-signed V1 payload.");
      return finish(true, activationRequired ? "required" : "not-required");
    }

    let issuerValid = false;
    try {
      issuerValid = await this.#signature.verify({
        envelope: envelopeData,
        payload: canonicalPayload,
        domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
        requiredAlgorithms: algorithmIds,
        expectedSigner: issuerDescriptor,
        allowExperimental: this.#allowExperimental,
        expectedTimestamp: payload.validity.issuedAt,
        now,
      });
    } catch {
      issuerValid = false;
    }
    if (!issuerValid) {
      addIssue("issuer-signature", "ISSUER_SIGNATURE_INVALID", "Issuer signature over the canonical V1 payload is invalid.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    checks["issuer-signature"] = true;

    const signerSubjects = new Map<string, { subjectId: string; descriptor: SignerDescriptor; binding: SubjectKeyBinding }>();
    if (payload.acceptancePolicy.mode !== "none") {
      for (const subject of payload.subjects) {
        const fingerprint = subject.acceptanceKeyBindingFingerprint;
        const binding = fingerprint === undefined
          ? undefined
          : subject.keyBindings?.find((candidate) => candidate.fingerprint === fingerprint);
        const descriptor = fingerprint === undefined
          ? undefined
          : signerDescriptors.find((candidate) => candidate.signerId === fingerprint);
        if (!fingerprint || !binding || !descriptor) {
          addIssue(
            "recipient-acceptance",
            "RECIPIENT_SIGNER_BINDING_INVALID",
            "A subject is missing its issuer-designated acceptance-key binding or signer descriptor.",
          );
          return finish(true, activationRequired ? "required" : "not-required");
        }
        signerSubjects.set(fingerprint, { subjectId: subject.subjectId, descriptor, binding });
      }
    }
    const acceptedSubjectIds = new Set<string>();
    for (const record of envelope.signatures) {
      if (record.signerId === trusted.signerId) continue;
      const resolvedSubject = signerSubjects.get(record.signerId);
      if (!resolvedSubject || acceptedSubjectIds.has(resolvedSubject.subjectId)) {
        addIssue("recipient-acceptance", "RECIPIENT_SIGNER_UNEXPECTED", "Envelope contains an unexpected or duplicate recipient acceptance signer.");
        return finish(true, activationRequired ? "required" : "not-required");
      }
      const recordJson = record.toJSON();
      if (typeof recordJson.timestamp !== "string") {
        addIssue("recipient-acceptance", "ACCEPTANCE_TIMESTAMP_MISSING", "Recipient acceptance record is missing its timestamp.");
        return finish(true, activationRequired ? "required" : "not-required");
      }
      try {
        assertCanonicalTimestamp(recordJson.timestamp, "recipientAcceptance.timestamp");
      } catch {
        addIssue("recipient-acceptance", "ACCEPTANCE_TIMESTAMP_INVALID", "Recipient acceptance timestamp is malformed.");
        return finish(true, activationRequired ? "required" : "not-required");
      }
      const acceptedAtMs = Date.parse(recordJson.timestamp);
      if (
        acceptedAtMs > nowMs ||
        acceptedAtMs < Math.max(issuedAtMs, notBeforeMs) ||
        (expiresAtMs !== undefined && acceptedAtMs >= expiresAtMs) ||
        recordJson.validUntil !== payload.validity.expiresAt
      ) {
        addIssue("recipient-acceptance", "ACCEPTANCE_TIME_INVALID", "Recipient acceptance timestamp or validUntil is outside the license validity window.");
        return finish(true, activationRequired ? "required" : "not-required");
      }
      const statement: RecipientAcceptanceStatementV1 = Object.freeze({
        protocolVersion: 1,
        payloadSchemaVersion: 1,
        containerVersion: 1,
        purpose: "accept-license",
        licenseId: payload.licenseId,
        issuerId: payload.issuer.issuerId,
        issuerKeyId: payload.issuer.keyId,
        payloadDigest: digestBytes(canonicalPayload),
        audience: Object.freeze([...payload.audience]),
        subjectId: resolvedSubject.subjectId,
        subjectKeyFingerprint: resolvedSubject.binding.fingerprint,
        requiredAlgorithms: Object.freeze([...algorithmIds]),
        acceptedAt: recordJson.timestamp,
      });
      const statementBytes = this.#cbor.encode(toCborValue(statement, "recipientAcceptanceStatement"), MJKLIC_V1_CBOR_OPTIONS);
      let acceptanceValid = false;
      try {
        acceptanceValid = await this.#signature.verify({
          envelope: envelopeData,
          payload: statementBytes,
          domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
          requiredAlgorithms: algorithmIds,
          expectedSigner: resolvedSubject.descriptor,
          allowExperimental: this.#allowExperimental,
          expectedTimestamp: recordJson.timestamp,
          now,
        });
      } catch {
        acceptanceValid = false;
      }
      if (!acceptanceValid) {
        addIssue("recipient-acceptance", "ACCEPTANCE_SIGNATURE_INVALID", "Recipient acceptance signature is invalid for subject " + resolvedSubject.subjectId + ".");
        return finish(true, activationRequired ? "required" : "not-required");
      }
      acceptedSubjectIds.add(resolvedSubject.subjectId);
    }
    if (envelope.signatures.length !== acceptedSubjectIds.size + 1) {
      addIssue("recipient-acceptance", "RECIPIENT_SIGNATURE_COUNT", "Envelope contains an unexpected number of signer records.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    const acceptancePolicy = payload.acceptancePolicy;
    if (
      (acceptancePolicy.mode === "none" && acceptedSubjectIds.size !== 0) ||
      (acceptancePolicy.mode === "all" && acceptedSubjectIds.size !== payload.subjects.length) ||
      (acceptancePolicy.mode === "threshold" && acceptedSubjectIds.size < acceptancePolicy.threshold)
    ) {
      addIssue("recipient-acceptance", "ACCEPTANCE_POLICY_NOT_MET", "The finalized license does not contain the distinct subject acceptances required by its signed acceptance policy.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    checks["recipient-acceptance"] = true;

    const seal = envelopeData.seal;
    if (!envelope.isSealed || seal === undefined || !isJsonObjectValue(seal)) {
      addIssue("seal", "ENVELOPE_SEAL_INVALID", "Finalized license must have a seal created by its independently trusted issuer.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    const sealHash = seal.hash;
    if (sealHash === undefined || !isJsonObjectValue(sealHash)) {
      addIssue("seal", "ENVELOPE_SEAL_INVALID", "Finalized license seal hash is malformed.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    const sealAlgorithm = sealHash.alg;
    const sealHashValue = sealHash.hash;
    const sealTimestamp = seal.timestamp;
    const sealedBy = seal.sealedBy;
    if (
      typeof sealAlgorithm !== "string" ||
      typeof sealHashValue !== "string" ||
      typeof sealTimestamp !== "string" ||
      typeof sealedBy !== "string" ||
      sealedBy !== trusted.signerId
    ) {
      addIssue("seal", "ENVELOPE_SEAL_INVALID", "Finalized license must have a seal created by its independently trusted issuer.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    try {
      assertCanonicalTimestamp(sealTimestamp, "envelope.seal.timestamp");
    } catch {
      addIssue("seal", "ENVELOPE_SEAL_TIMESTAMP_INVALID", "Envelope seal timestamp is malformed.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    if (Date.parse(sealTimestamp) > nowMs ||
        Date.parse(sealTimestamp) < issuedAtMs ||
        (expiresAtMs !== undefined && Date.parse(sealTimestamp) >= expiresAtMs)) {
      addIssue("seal", "ENVELOPE_SEAL_TIME_INVALID", "Envelope seal timestamp is outside the license validity window.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    let sealValid = false;
    try {
      sealValid = await this.#signature.verifySeal(envelopeData);
    } catch {
      sealValid = false;
    }
    if (!sealValid) {
      addIssue("seal", "ENVELOPE_SEAL_INVALID", "Majik Signature V2 envelope seal verification failed.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    checks.seal = true;

    const attestation = license.document.proofs.finalizationAttestation;
    if (!attestation) {
      addIssue("finalization-attestation", "FINALIZATION_ATTESTATION_MISSING", "Finalized license is missing its issuer finalization attestation.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    const statement = attestation.statement;
    let finalizationValid = false;
    try {
      assertCanonicalTimestamp(statement.finalizedAt, "finalization.finalizedAt");
      const statementSealHash = statement.sealHash;
      const actualSealHash = {
        algorithm: sealAlgorithm.replace(/^hash:/, ""),
        value: sealHashValue,
      };
      const payloadDigest = digestBytes(canonicalPayload);
      const sealedEnvelopeBytes = this.#cbor.encode(
        this.#signatureWire.envelopeToWire(envelopeData),
        MJKLIC_V1_CBOR_OPTIONS,
      );
      const sealedEnvelopeDigest = digestBytes(sealedEnvelopeBytes);
      const expectedStatementValid =
        statement.protocolVersion === 1 &&
        statement.payloadSchemaVersion === 1 &&
        statement.containerVersion === 1 &&
        statement.licenseId === payload.licenseId &&
        statement.issuerId === payload.issuer.issuerId &&
        sameDigest(statement.payloadDigest, payloadDigest) &&
        sameDigest(statement.sealedEnvelopeDigest, sealedEnvelopeDigest) &&
        sameDigest(statementSealHash, actualSealHash) &&
        statement.sealTimestamp === sealTimestamp &&
        statement.sealedBy === trusted.signerId &&
        sameStrings(statement.requiredAlgorithms, algorithmIds) &&
        Date.parse(statement.finalizedAt) >= Date.parse(sealTimestamp) &&
        Date.parse(statement.finalizedAt) <= nowMs;
      if (expectedStatementValid && typeof this.#signature.verifyDetached === "function") {
        const statementBytes = this.#cbor.encode(
          toCborValue(statement, "finalizationStatement"),
          MJKLIC_V1_CBOR_OPTIONS,
        );
        finalizationValid = await this.#signature.verifyDetached({
          record: attestation.issuerSignature,
          payload: statementBytes,
          domain: MJKLIC_V1_FINALIZATION_DOMAIN,
          requiredAlgorithms: algorithmIds,
          expectedSigner: issuerDescriptor,
          allowExperimental: this.#allowExperimental,
          expectedTimestamp: statement.finalizedAt,
          expectedValidUntil: payload.validity.expiresAt,
          now,
        });
      }
    } catch {
      finalizationValid = false;
    }
    if (!finalizationValid) {
      addIssue("finalization-attestation", "FINALIZATION_ATTESTATION_INVALID", "Issuer finalization attestation does not authenticate the exact payload, sealed envelope, seal, and algorithm policy.");
      return finish(true, activationRequired ? "required" : "not-required");
    }
    checks["finalization-attestation"] = true;

    this.#evaluateConstraints(payload, options, checks, addIssue);
    await this.#evaluateCriticalExtensions(payload, options, now, checks, addIssue);

    if (payload.revocation || options.requireRevocationCheck) {
      if (!payload.revocation) {
        addIssue("revocation", "REVOCATION_REFERENCE_MISSING", "A revocation check was required but the license has no signed revocation reference.");
      } else if (!this.#revocationProvider) {
        addIssue("revocation", "REVOCATION_PROVIDER_UNAVAILABLE", "A license with a revocation reference requires a configured revocation provider.");
      } else {
        const maximumStatusAgeSeconds = options.maximumRevocationStatusAgeSeconds ??
          DEFAULT_REVOCATION_STATUS_MAX_AGE_SECONDS;
        if (
          !Number.isSafeInteger(maximumStatusAgeSeconds) ||
          maximumStatusAgeSeconds < 1 ||
          maximumStatusAgeSeconds > MAX_REVOCATION_STATUS_MAX_AGE_SECONDS
        ) {
          addIssue(
            "revocation",
            "REVOCATION_MAX_AGE_INVALID",
            `maximumRevocationStatusAgeSeconds must be a positive safe integer no greater than ${MAX_REVOCATION_STATUS_MAX_AGE_SECONDS}.`,
          );
        } else {
          try {
            const status = await this.#revocationProvider.check(payload.revocation, {
              licenseId: payload.licenseId,
              issuerId: payload.issuer.issuerId,
              now,
              maximumStatusAgeSeconds,
            });
            assertCanonicalTimestamp(status.checkedAt, "revocation.checkedAt");
            assertCanonicalTimestamp(status.expiresAt, "revocation.expiresAt");

            const checkedAtMs = Date.parse(status.checkedAt);
            const expiresAtMs = Date.parse(status.expiresAt);
            const statusAgeMs = nowMs - checkedAtMs;
            const contextMatches =
              status.revocationId === payload.revocation.revocationId &&
              status.licenseId === payload.licenseId &&
              status.issuerId === payload.issuer.issuerId;
            const freshnessValid =
              checkedAtMs <= nowMs &&
              statusAgeMs <= maximumStatusAgeSeconds * 1_000 &&
              expiresAtMs > nowMs &&
              expiresAtMs > checkedAtMs;

            if (!contextMatches) {
              addIssue(
                "revocation",
                "REVOCATION_STATUS_CONTEXT_MISMATCH",
                "Revocation status is bound to a different revocation reference, license, or issuer.",
              );
            } else if (!freshnessValid) {
              addIssue(
                "revocation",
                "REVOCATION_STATUS_STALE_OR_INVALID",
                "Revocation status is future-dated, stale, expired, or has an invalid validity interval.",
              );
            } else if (status.status === "revoked") {
              addIssue("revocation", "LICENSE_REVOKED", "The trusted revocation provider reports that this license is revoked.");
            } else if (status.status !== "good") {
              addIssue("revocation", "REVOCATION_STATUS_UNKNOWN", "The trusted revocation provider could not establish a good status for this license.");
            } else {
              checks.revocation = true;
            }
          } catch {
            addIssue("revocation", "REVOCATION_CHECK_FAILED", "Unable to obtain a fresh, valid revocation status.");
          }
        }
      }
    }

    if (options.deviceProof !== undefined && payload.deviceBindingPolicy?.mode !== "registered-key") {
      addIssue(
        "device",
        "UNEXPECTED_DEVICE_PROOF",
        "A device proof was supplied but the signed license does not require registered-device proof.",
      );
    } else if (payload.deviceBindingPolicy?.mode === "registered-key") {
      if (allowMissingDeviceProof && options.deviceProof === undefined) {
        // Private challenge-preparation path only. This is never returned as an
        // authorization result; public verification still requires the proof.
        checks.device = true;
      } else {
        const deviceIssue = await this.#verifyDeviceProof(license, options, now, nowMs);
        if (deviceIssue) {
          const messages: Readonly<Record<string, string>> = Object.freeze({
            DEVICE_SUBJECT_REQUIRED: "Device proof verification requires an authenticated subject ID.",
            DEVICE_AUDIENCE_REQUIRED: "Device proof verification requires one requested audience.",
            DEVICE_FINGERPRINT_REQUIRED: "Device proof verification requires a trusted current device fingerprint.",
            DEVICE_PROOF_REQUIRED: "This license requires a fresh registered-device proof.",
            DEVICE_REGISTRY_UNAVAILABLE: "The trusted device registry is unavailable; device verification fails closed.",
            DEVICE_REGISTRATION_NOT_FOUND: "No active device registration matches this subject and fingerprint.",
            DEVICE_REGISTRATION_INVALID: "The trusted device registry returned an invalid or mismatched registration.",
            DEVICE_KEY_RETIRED: "The registered device key has been retired.",
            DEVICE_KEY_REVOKED: "The registered device key has been revoked.",
            DEVICE_FINGERPRINT_NOT_ALLOWED: "The registered device fingerprint is not allowed by the signed license policy.",
            DEVICE_ALGORITHM_SET_INVALID: "The registered device algorithm set is unsupported, duplicated, or incomplete.",
            DEVICE_CHALLENGE_INVALID: "Device challenge or proof timestamps are malformed or outside policy.",
            DEVICE_PROOF_INVALID: "Device detached signature is invalid for the trusted registered key and algorithm set.",
            DEVICE_STATE_UNAVAILABLE: "Device replay state is unavailable; verification fails closed.",
            DEVICE_CHALLENGE_NOT_FOUND: "Device challenge is unknown to the configured state provider.",
            DEVICE_CHALLENGE_EXPIRED: "Device challenge has expired.",
            DEVICE_CHALLENGE_BINDING_MISMATCH: "Device challenge does not match the verified license, subject, and registered device.",
            DEVICE_PROOF_REPLAY: "Device challenge has already been consumed by a different proof.",
          });
          addIssue("device", deviceIssue, messages[deviceIssue] ?? "Registered-device proof verification failed.");
        } else {
          checks.device = true;
        }
      }
    }

    let activationStatus: VerificationResult["activationStatus"] = "not-required";
    if (payload.activationPolicy.mode === "required") {
      checks.activation = false;
      activationStatus = "required";
      const receipt = options.activationReceipt;
      if (receipt) {
        const receiptStatement = receipt && typeof receipt === "object"
          ? receipt.statement
          : undefined;
        if (!receiptStatement || typeof receiptStatement !== "object" || Array.isArray(receiptStatement)) {
          activationStatus = "invalid";
          addIssue("activation", "ACTIVATION_RECEIPT_INVALID", "Activation receipt statement is missing or malformed.");
        } else if (!this.#activationVerifier) {
          activationStatus = "invalid";
          addIssue("activation", "ACTIVATION_VERIFIER_UNAVAILABLE", "An activation receipt was supplied but no trusted activation receipt verifier is configured.");
        } else if (!options.subjectId) {
          activationStatus = "invalid";
          addIssue("activation", "ACTIVATION_SUBJECT_REQUIRED", "Activation receipt verification requires an authenticated subject ID.");
        } else {
          const subject = payload.subjects.find((candidate) => candidate.subjectId === options.subjectId);
          const subjectBindings = subject?.keyBindings ?? [];
          const isFirstTimeEnrollment = subjectBindings.length === 0;
          const matches = subjectBindings.filter((binding) =>
            binding.fingerprint === receiptStatement.recipientKeyFingerprint,
          );
          const matchedBinding = matches[0];
          const firstTimeBinding = receiptStatement.recipientKeyBinding;
          const selectedBinding = isFirstTimeEnrollment ? firstTimeBinding : matchedBinding;
          const exactLicenseDigest = digestBytes(license.toBytes());
          const receiptDigest = receiptStatement.finalizedLicenseDigest;
          const receiptDigestWellFormed = Boolean(
            receiptDigest &&
            typeof receiptDigest === "object" &&
            typeof receiptDigest.algorithm === "string" &&
            typeof receiptDigest.value === "string",
          );
          const firstTimePolicyAllowed =
            payload.acceptancePolicy.mode === "none" &&
            (payload.subjectProofPolicy === undefined || payload.subjectProofPolicy.mode === "none");
          if (
            receipt.format !== "MJKLIC-ACTIVATION-RECEIPT" ||
            receipt.version !== 1 ||
            receiptStatement.purpose !== "activate-license" ||
            !receiptStatement.activationAuthority ||
            typeof receiptStatement.activationAuthority.authorityId !== "string" ||
            typeof receiptStatement.activationAuthority.keyId !== "string" ||
            !subject ||
            !selectedBinding ||
            (!isFirstTimeEnrollment && (matches.length !== 1 || !matchedBinding)) ||
            (isFirstTimeEnrollment && !firstTimePolicyAllowed) ||
            (isFirstTimeEnrollment &&
              (firstTimeBinding.enrolledAt !== undefined ||
                firstTimeBinding.enrollmentProofId !== undefined)) ||
            selectedBinding.fingerprint !== receiptStatement.recipientKeyFingerprint ||
            receiptStatement.recipientKeyBinding?.fingerprint !== receiptStatement.recipientKeyFingerprint ||
            receiptStatement.licenseId !== payload.licenseId ||
            receiptStatement.issuerId !== payload.issuer.issuerId ||
            receiptStatement.subjectId !== options.subjectId ||
            !receiptDigestWellFormed ||
            !sameDigest(receiptDigest, exactLicenseDigest)
          ) {
            activationStatus = "invalid";
            addIssue(
              "activation",
              "ACTIVATION_RECEIPT_BINDING_INVALID",
              "Activation receipt does not bind this exact finalized license, issuer, subject, and eligible recipient key.",
            );
          } else {
            try {
              const activationContext = {
                licenseId: payload.licenseId,
                finalizedLicenseDigest: exactLicenseDigest,
                issuerId: payload.issuer.issuerId,
                subjectId: options.subjectId,
                recipientKeyFingerprint: selectedBinding.fingerprint,
                licenseIssuedAt: payload.validity.issuedAt,
                ...(payload.validity.notBefore !== undefined
                  ? { licenseNotBefore: payload.validity.notBefore }
                  : {}),
                ...(payload.validity.expiresAt !== undefined
                  ? { licenseExpiresAt: payload.validity.expiresAt }
                  : {}),
                ...(options.deviceKeyFingerprint !== undefined
                  ? { deviceKeyFingerprint: options.deviceKeyFingerprint }
                  : {}),
                now,
              } as const;
              const activationResult = await this.#activationVerifier.verify(
                receipt,
                isFirstTimeEnrollment
                  ? { ...activationContext, recipientKeyEnrollment: "first-time" }
                  : { ...activationContext, expectedSubjectKeyBinding: selectedBinding },
              );
              if (activationResult.valid) {
                activationStatus = "activated";
                checks.activation = true;
              } else {
                activationStatus = "invalid";
                addIssue("activation", activationResult.reasonCode ?? "ACTIVATION_RECEIPT_INVALID", "Activation receipt verification failed.");
              }
            } catch {
              activationStatus = "invalid";
              addIssue("activation", "ACTIVATION_RECEIPT_VERIFICATION_FAILED", "Activation receipt verification could not be completed.");
            }
          }
        }
      } else {
        addIssue("activation", "ACTIVATION_REQUIRED", "This license requires a separate valid activation receipt before entitlements may be used.");
      }
    } else if (options.activationReceipt !== undefined) {
      activationStatus = "invalid";
      checks.activation = false;
      addIssue("activation", "UNEXPECTED_ACTIVATION_RECEIPT", "A license with activationPolicy none must not be supplied an activation receipt.");
    }

    if (options.subjectSessionProof !== undefined && payload.subjectProofPolicy?.mode !== "session") {
      addIssue(
        "subject",
        "UNEXPECTED_SUBJECT_SESSION_PROOF",
        "A subject session proof was supplied but the signed license does not require session proof.",
      );
    } else if (payload.subjectProofPolicy?.mode === "session") {
      if (allowMissingSubjectSessionProof && options.subjectSessionProof === undefined) {
        // This private path is used only to prepare a fresh challenge. It is
        // never returned as a verification result to the application.
        checks.subject = true;
      } else {
        const sessionIssue = await this.#verifySubjectSessionProof(
          license,
          options,
          algorithmIds,
          now,
          nowMs,
        );
        if (sessionIssue) {
          const messages: Readonly<Record<string, string>> = Object.freeze({
            SUBJECT_SESSION_SUBJECT_REQUIRED: "Session proof verification requires an authenticated subject ID.",
            SUBJECT_SESSION_AUDIENCE_REQUIRED: "Session proof verification requires one requested audience.",
            SUBJECT_SESSION_PROOF_REQUIRED: "This license requires a fresh subject session proof.",
            SUBJECT_SESSION_BINDING_INVALID: "The subject does not have one unique issuer-authenticated session key binding.",
            SUBJECT_SESSION_CHALLENGE_INVALID: "Subject session challenge or proof timestamps are malformed or outside policy.",
            SUBJECT_SESSION_PROOF_INVALID: "Subject session detached signature is invalid for the issuer-authenticated key and algorithm set.",
            SUBJECT_SESSION_STATE_UNAVAILABLE: "Subject session replay state is unavailable; verification fails closed.",
            SUBJECT_SESSION_CHALLENGE_NOT_FOUND: "Subject session challenge is unknown to the configured state provider.",
            SUBJECT_SESSION_CHALLENGE_EXPIRED: "Subject session challenge has expired.",
            SUBJECT_SESSION_CHALLENGE_BINDING_MISMATCH: "Subject session challenge does not match the verified license and subject context.",
            SUBJECT_SESSION_PROOF_REPLAY: "Subject session challenge has already been consumed by a different proof.",
          });
          addIssue("subject", sessionIssue, messages[sessionIssue] ?? "Subject session proof verification failed.");
        } else {
          checks.subject = true;
        }
      }
    }

    return finish(true, activationStatus);
  }

  #deviceKeySetDigest(device: RegisteredDeviceKeyV1): LicenseDigest {
    const canonicalKeys = [...device.keys].sort((left, right) =>
      left.algorithmId < right.algorithmId ? -1 :
        left.algorithmId > right.algorithmId ? 1 : 0,
    );
    const bytes = this.#cbor.encode(
      toCborValue(canonicalKeys, "registeredDeviceKey.keys"),
      MJKLIC_V1_CBOR_OPTIONS,
    );
    if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
      throw new MajikLicenseConfigurationError("Registered device public keys did not encode to canonical CBOR bytes");
    }
    return digestBytes(bytes);
  }

  async #verifyDeviceProof(
    license: MajikLicense,
    options: VerificationOptions,
    now: string,
    nowMs: number,
  ): Promise<string | undefined> {
    if (!options.subjectId) return "DEVICE_SUBJECT_REQUIRED";
    if (!options.audience) return "DEVICE_AUDIENCE_REQUIRED";
    const proof: DeviceProofV1 | undefined = options.deviceProof;
    if (!proof) return "DEVICE_PROOF_REQUIRED";
    if (typeof options.deviceKeyFingerprint !== "string" ||
        options.deviceKeyFingerprint.length === 0 ||
        options.deviceKeyFingerprint.length > 256 ||
        options.deviceKeyFingerprint.trim() !== options.deviceKeyFingerprint) {
      return "DEVICE_FINGERPRINT_REQUIRED";
    }
    if (!this.#deviceProofState) return "DEVICE_STATE_UNAVAILABLE";

    try {
      const proofRecord = assertPlainRecord(proof, "deviceProof");
      assertExactKeys(proofRecord, ["challenge", "provedAt", "signature"], "deviceProof");
      assertNoUndefinedFields(proofRecord, "deviceProof");
      const challengeRecord = assertPlainRecord(proof.challenge, "deviceProof.challenge");
      assertExactKeys(
        challengeRecord,
        ["challengeId", "nonce", "issuedAt", "expiresAt"],
        "deviceProof.challenge",
      );
      assertNoUndefinedFields(challengeRecord, "deviceProof.challenge");
    } catch {
      return "DEVICE_CHALLENGE_INVALID";
    }

    const challenge = proof.challenge;
    if (
      !challenge ||
      typeof challenge.challengeId !== "string" ||
      challenge.challengeId.trim().length === 0 ||
      challenge.challengeId.length > 256 ||
      !(challenge.nonce instanceof Uint8Array) ||
      challenge.nonce.byteLength !== 32 ||
      !isJsonObjectValue(proof.signature)
    ) {
      return "DEVICE_CHALLENGE_INVALID";
    }
    let signatureRecord: ReturnType<typeof cloneAndFreezeJsonObject>;
    try {
      signatureRecord = cloneAndFreezeJsonObject(
        proof.signature,
        16,
        "deviceProof.signature",
      );
    } catch {
      return "DEVICE_PROOF_INVALID";
    }

    let issuedAtMs: number;
    let expiresAtMs: number;
    let provedAtMs: number;
    try {
      assertCanonicalTimestamp(challenge.issuedAt, "deviceProof.challenge.issuedAt");
      assertCanonicalTimestamp(challenge.expiresAt, "deviceProof.challenge.expiresAt");
      assertCanonicalTimestamp(proof.provedAt, "deviceProof.provedAt");
      issuedAtMs = Date.parse(challenge.issuedAt);
      expiresAtMs = Date.parse(challenge.expiresAt);
      provedAtMs = Date.parse(proof.provedAt);
    } catch {
      return "DEVICE_CHALLENGE_INVALID";
    }

    const licenseIssuedAtMs = Date.parse(license.payload.validity.issuedAt);
    const notBeforeMs = Date.parse(
      license.payload.validity.notBefore ?? license.payload.validity.issuedAt,
    );
    const licenseExpiresAtMs = license.payload.validity.expiresAt === undefined
      ? undefined
      : Date.parse(license.payload.validity.expiresAt);
    const maximumAgeMs = MAX_DEVICE_PROOF_CHALLENGE_AGE_SECONDS * 1_000;
    if (
      issuedAtMs < licenseIssuedAtMs ||
      issuedAtMs < notBeforeMs ||
      issuedAtMs > nowMs ||
      expiresAtMs <= issuedAtMs ||
      expiresAtMs <= nowMs ||
      expiresAtMs - issuedAtMs > maximumAgeMs ||
      (licenseExpiresAtMs !== undefined && expiresAtMs > licenseExpiresAtMs) ||
      provedAtMs < issuedAtMs ||
      provedAtMs > nowMs ||
      provedAtMs >= expiresAtMs ||
      nowMs - provedAtMs > maximumAgeMs ||
      nowMs - issuedAtMs > maximumAgeMs
    ) {
      return "DEVICE_CHALLENGE_INVALID";
    }

    const resolution = await this.#resolveRegisteredDevice(
      license,
      options.subjectId,
      options.audience,
      options.deviceKeyFingerprint,
      now,
    );
    if (!resolution.success) return resolution.code;
    const device = resolution.device;
    if (issuedAtMs < Date.parse(device.registeredAt)) return "DEVICE_CHALLENGE_INVALID";

    let statementBytes: Uint8Array;
    try {
      const statement = buildDeviceProofStatementV1({
        license,
        challenge,
        device,
        subjectId: options.subjectId,
        audience: options.audience,
        provedAt: proof.provedAt,
        cbor: this.#cbor,
      });
      statementBytes = encodeDeviceProofStatementV1(statement, this.#cbor);
    } catch {
      return "DEVICE_CHALLENGE_INVALID";
    }

    let signatureValid = false;
    try {
      if (typeof this.#signature.verifyDetached !== "function") {
        return "DEVICE_PROOF_INVALID";
      }
      signatureValid = await this.#signature.verifyDetached({
        record: signatureRecord,
        payload: statementBytes,
        domain: MJKLIC_V1_DEVICE_SESSION_DOMAIN,
        requiredAlgorithms: device.requiredAlgorithms,
        expectedSigner: resolution.signer,
        allowExperimental: this.#allowExperimental,
        expectedTimestamp: proof.provedAt,
        expectedValidUntil: challenge.expiresAt,
        now,
      });
    } catch {
      signatureValid = false;
    }
    if (!signatureValid) return "DEVICE_PROOF_INVALID";

    let proofDigest: LicenseDigest;
    try {
      const signatureBytes = this.#cbor.encode(
        toCborValue(signatureRecord, "deviceProof.signature"),
        MJKLIC_V1_CBOR_OPTIONS,
      );
      if (!(signatureBytes instanceof Uint8Array) || signatureBytes.byteLength === 0) {
        return "DEVICE_PROOF_INVALID";
      }
      proofDigest = digestBytes(signatureBytes);
    } catch {
      return "DEVICE_PROOF_INVALID";
    }

    const consumptionRequest = {
      licenseId: license.payload.licenseId,
      finalizedLicenseDigest: digestBytes(license.toBytes()),
      payloadDigest: digestBytes(this.#canonicalizer.encode(license.payload)),
      issuerId: license.payload.issuer.issuerId,
      issuerKeyId: license.payload.issuer.keyId,
      subjectId: options.subjectId,
      audience: options.audience,
      deviceId: device.deviceId,
      deviceSignerId: device.signerId,
      deviceKeySetDigest: this.#deviceKeySetDigest(device),
      deviceKeyFingerprint: device.fingerprint,
      requiredAlgorithms: Object.freeze(Array.from(device.requiredAlgorithms)),
      now,
      challenge: Object.freeze({
        challengeId: challenge.challengeId,
        nonce: Uint8Array.from(challenge.nonce),
        issuedAt: challenge.issuedAt,
        expiresAt: challenge.expiresAt,
      }),
      provedAt: proof.provedAt,
      proofDigest,
    } as const;

    let consumption: DeviceProofChallengeConsumptionResult;
    try {
      consumption = await this.#deviceProofState.consumeChallenge(consumptionRequest);
    } catch {
      return "DEVICE_STATE_UNAVAILABLE";
    }
    if (!consumption || typeof consumption !== "object") {
      return "DEVICE_STATE_UNAVAILABLE";
    }
    switch (consumption.status) {
      case "consumed":
      case "already-consumed":
        return undefined;
      case "challenge-not-found":
        return "DEVICE_CHALLENGE_NOT_FOUND";
      case "challenge-expired":
        return "DEVICE_CHALLENGE_EXPIRED";
      case "challenge-binding-mismatch":
        return "DEVICE_CHALLENGE_BINDING_MISMATCH";
      case "replay-detected":
        return "DEVICE_PROOF_REPLAY";
      default:
        return "DEVICE_STATE_UNAVAILABLE";
    }
  }

  async #verifySubjectSessionProof(
    license: MajikLicense,
    options: VerificationOptions,
    requiredAlgorithms: readonly string[],
    now: string,
    nowMs: number,
  ): Promise<string | undefined> {
    if (!options.subjectId) return "SUBJECT_SESSION_SUBJECT_REQUIRED";
    if (!options.audience) return "SUBJECT_SESSION_AUDIENCE_REQUIRED";
    const proof = options.subjectSessionProof;
    if (!proof) return "SUBJECT_SESSION_PROOF_REQUIRED";
    if (!this.#subjectSessionProofState) return "SUBJECT_SESSION_STATE_UNAVAILABLE";

    try {
      const proofRecord = assertPlainRecord(proof, "subjectSessionProof");
      assertExactKeys(proofRecord, ["challenge", "provedAt", "signature"], "subjectSessionProof");
      assertNoUndefinedFields(proofRecord, "subjectSessionProof");
      const challengeRecord = assertPlainRecord(proof.challenge, "subjectSessionProof.challenge");
      assertExactKeys(challengeRecord, ["challengeId", "nonce", "issuedAt", "expiresAt"], "subjectSessionProof.challenge");
      assertNoUndefinedFields(challengeRecord, "subjectSessionProof.challenge");
    } catch {
      return "SUBJECT_SESSION_CHALLENGE_INVALID";
    }

    const subject = license.payload.subjects.find(
      (candidate) => candidate.subjectId === options.subjectId,
    );
    const bindings = subject?.keyBindings ?? [];
    if (bindings.length !== 1 || !bindings[0]) return "SUBJECT_SESSION_BINDING_INVALID";
    const binding = bindings[0];
    const challenge = proof.challenge;
    if (!challenge || typeof challenge.challengeId !== "string" ||
        challenge.challengeId.trim().length === 0 || challenge.challengeId.length > 256 ||
        !(challenge.nonce instanceof Uint8Array) || challenge.nonce.byteLength !== 32 ||
        !isJsonObjectValue(proof.signature)) {
      return "SUBJECT_SESSION_CHALLENGE_INVALID";
    }

    const maxAgeSeconds = license.payload.subjectProofPolicy?.mode === "session"
      ? license.payload.subjectProofPolicy.maxAgeSeconds
      : 0;
    const maxAgeMs = maxAgeSeconds * 1_000;
    let issuedAtMs: number;
    let expiresAtMs: number;
    let provedAtMs: number;
    try {
      assertCanonicalTimestamp(challenge.issuedAt, "subjectSessionChallenge.issuedAt");
      assertCanonicalTimestamp(challenge.expiresAt, "subjectSessionChallenge.expiresAt");
      assertCanonicalTimestamp(proof.provedAt, "subjectSessionProof.provedAt");
      issuedAtMs = Date.parse(challenge.issuedAt);
      expiresAtMs = Date.parse(challenge.expiresAt);
      provedAtMs = Date.parse(proof.provedAt);
    } catch {
      return "SUBJECT_SESSION_CHALLENGE_INVALID";
    }
    const licenseIssuedAtMs = Date.parse(license.payload.validity.issuedAt);
    const notBeforeMs = Date.parse(
      license.payload.validity.notBefore ?? license.payload.validity.issuedAt,
    );
    const licenseExpiresAtMs = license.payload.validity.expiresAt === undefined
      ? undefined
      : Date.parse(license.payload.validity.expiresAt);
    if (
      issuedAtMs < licenseIssuedAtMs ||
      issuedAtMs < notBeforeMs ||
      issuedAtMs > nowMs ||
      expiresAtMs <= issuedAtMs ||
      expiresAtMs <= nowMs ||
      expiresAtMs - issuedAtMs > maxAgeMs ||
      (licenseExpiresAtMs !== undefined && expiresAtMs > licenseExpiresAtMs) ||
      provedAtMs < issuedAtMs ||
      provedAtMs > nowMs ||
      provedAtMs >= expiresAtMs ||
      nowMs - provedAtMs > maxAgeMs ||
      nowMs - issuedAtMs > maxAgeMs
    ) {
      return "SUBJECT_SESSION_CHALLENGE_INVALID";
    }

    let statementBytes: Uint8Array;
    try {
      const statement = buildSubjectSessionProofStatement({
        license,
        challenge,
        subjectId: options.subjectId,
        audience: options.audience,
        provedAt: proof.provedAt,
        cbor: this.#cbor,
      });
      statementBytes = encodeSubjectSessionProofStatement(statement, this.#cbor);
    } catch {
      return "SUBJECT_SESSION_CHALLENGE_INVALID";
    }

    let signatureValid = false;
    try {
      if (typeof this.#signature.verifyDetached !== "function") {
        return "SUBJECT_SESSION_PROOF_INVALID";
      }
      signatureValid = await this.#signature.verifyDetached({
        record: proof.signature,
        payload: statementBytes,
        domain: MJKLIC_V1_SUBJECT_SESSION_DOMAIN,
        requiredAlgorithms,
        expectedSigner: descriptorFromBinding(binding, requiredAlgorithms),
        allowExperimental: this.#allowExperimental,
        expectedTimestamp: proof.provedAt,
        expectedValidUntil: challenge.expiresAt,
        now,
      });
    } catch {
      signatureValid = false;
    }
    if (!signatureValid) return "SUBJECT_SESSION_PROOF_INVALID";

    let proofDigest: LicenseDigest;
    try {
      const signatureBytes = this.#cbor.encode(
        toCborValue(proof.signature, "subjectSessionProof.signature"),
        MJKLIC_V1_CBOR_OPTIONS,
      );
      if (!(signatureBytes instanceof Uint8Array) || signatureBytes.byteLength === 0) {
        return "SUBJECT_SESSION_PROOF_INVALID";
      }
      proofDigest = digestBytes(signatureBytes);
    } catch {
      return "SUBJECT_SESSION_PROOF_INVALID";
    }

    const consumptionRequest = {
      licenseId: license.payload.licenseId,
      finalizedLicenseDigest: digestBytes(license.toBytes()),
      payloadDigest: digestBytes(this.#canonicalizer.encode(license.payload)),
      issuerId: license.payload.issuer.issuerId,
      issuerKeyId: license.payload.issuer.keyId,
      subjectId: options.subjectId,
      audience: options.audience,
      subjectKeyFingerprint: binding.fingerprint,
      requiredAlgorithms: Object.freeze([...requiredAlgorithms]),
      maxAgeSeconds,
      now,
      challenge: Object.freeze({
        challengeId: challenge.challengeId,
        nonce: Uint8Array.from(challenge.nonce),
        issuedAt: challenge.issuedAt,
        expiresAt: challenge.expiresAt,
      }),
      provedAt: proof.provedAt,
      proofDigest,
    } as const;
    let consumption: SubjectSessionChallengeConsumptionResult;
    try {
      consumption = await this.#subjectSessionProofState.consumeChallenge(consumptionRequest);
    } catch {
      return "SUBJECT_SESSION_STATE_UNAVAILABLE";
    }
    if (!consumption || typeof consumption !== "object") {
      return "SUBJECT_SESSION_STATE_UNAVAILABLE";
    }
    switch (consumption.status) {
      case "consumed":
      case "already-consumed":
        return undefined;
      case "challenge-not-found":
        return "SUBJECT_SESSION_CHALLENGE_NOT_FOUND";
      case "challenge-expired":
        return "SUBJECT_SESSION_CHALLENGE_EXPIRED";
      case "challenge-binding-mismatch":
        return "SUBJECT_SESSION_CHALLENGE_BINDING_MISMATCH";
      case "replay-detected":
        return "SUBJECT_SESSION_PROOF_REPLAY";
      default:
        return "SUBJECT_SESSION_STATE_UNAVAILABLE";
    }
  }

  #evaluateConstraints(
    payload: LicensePayloadV1,
    options: VerificationOptions,
    checks: CheckMap,
    addIssue: (check: VerificationCheck, code: string, message: string) => void,
  ): void {
    const constraints = payload.constraints ?? [];
    if (constraints.length === 0) {
      checks.constraints = true;
      return;
    }
    for (const constraint of constraints) {
      if ("subjectId" in constraint && constraint.subjectId !== undefined &&
          options.subjectId !== undefined && constraint.subjectId !== options.subjectId) {
        continue;
      }
      switch (constraint.type) {
        case "max-devices":
          if (options.deviceCount === undefined) {
            addIssue("constraints", "DEVICE_COUNT_REQUIRED", "The max-devices constraint requires a verified device count.");
          } else if (!Number.isSafeInteger(options.deviceCount) || options.deviceCount < 0) {
            addIssue("constraints", "DEVICE_COUNT_INVALID", "Device count must be a non-negative safe integer.");
          } else if (options.deviceCount > constraint.maximum) {
            addIssue("constraints", "MAX_DEVICES_EXCEEDED", "The license device-count constraint has been exceeded.");
          }
          break;
        case "minimum-version":
          if (options.applicationVersion === undefined) {
            addIssue("constraints", "APPLICATION_VERSION_REQUIRED", "The minimum-version constraint requires the running application version.");
          } else {
            const compared = compareVersions(options.applicationVersion, constraint.version);
            if (compared === undefined) {
              addIssue("constraints", "APPLICATION_VERSION_INVALID", "Application versions must use numeric dotted components for deterministic constraint evaluation.");
            } else if (compared < 0) {
              addIssue("constraints", "MINIMUM_VERSION_NOT_MET", "The running application version is below the license minimum.");
            }
          }
          break;
        case "maximum-version":
          if (options.applicationVersion === undefined) {
            addIssue("constraints", "APPLICATION_VERSION_REQUIRED", "The maximum-version constraint requires the running application version.");
          } else {
            const compared = compareVersions(options.applicationVersion, constraint.version);
            if (compared === undefined) {
              addIssue("constraints", "APPLICATION_VERSION_INVALID", "Application versions must use numeric dotted components for deterministic constraint evaluation.");
            } else if (compared > 0) {
              addIssue("constraints", "MAXIMUM_VERSION_EXCEEDED", "The running application version exceeds the license maximum.");
            }
          }
          break;
        case "region-allowlist":
          if (options.region === undefined) {
            addIssue("constraints", "REGION_REQUIRED", "The region-allowlist constraint requires a verified region.");
          } else if (!constraint.regions.includes(options.region)) {
            addIssue("constraints", "REGION_NOT_ALLOWED", "The current region is not permitted by the license.");
          }
          break;
        case "custom":
          addIssue("constraints", "CUSTOM_CONSTRAINT_UNSUPPORTED", "Custom constraints require an application-specific policy evaluator and cannot be accepted by the generic V1 verifier.");
          break;
      }
    }
    if (checks.constraints !== false) checks.constraints = true;
  }

  async #evaluateCriticalExtensions(
    payload: LicensePayloadV1,
    options: VerificationOptions,
    now: string,
    checks: CheckMap,
    addIssue: (check: VerificationCheck, code: string, message: string) => void,
  ): Promise<void> {
    const criticalExtensions = (payload.extensions ?? []).filter((extension) => extension.critical);
    if (criticalExtensions.length === 0) {
      checks.extensions = (payload.extensions?.length ?? 0) === 0 ? "not-applicable" : true;
      return;
    }

    if (!this.#criticalExtensionEvaluator) {
      addIssue(
        "extensions",
        "CRITICAL_EXTENSION_EVALUATOR_UNAVAILABLE",
        "The license requires critical extension semantics, but no trusted evaluator is configured.",
      );
      return;
    }

    const context: CriticalExtensionEvaluationContext = Object.freeze({
      licenseId: payload.licenseId,
      issuerId: payload.issuer.issuerId,
      ...(options.audience !== undefined ? { audience: options.audience } : {}),
      ...(options.subjectId !== undefined ? { subjectId: options.subjectId } : {}),
      now,
    });

    for (const extension of criticalExtensions) {
      let supported = false;
      try {
        supported = this.#criticalExtensionEvaluator.supports(extension.namespace) === true;
      } catch {
        addIssue(
          "extensions",
          "CRITICAL_EXTENSION_EVALUATION_FAILED",
          "The configured critical extension evaluator could not resolve extension support.",
        );
        return;
      }
      if (!supported) {
        addIssue(
          "extensions",
          "CRITICAL_EXTENSION_UNSUPPORTED",
          "The license contains a critical extension whose namespace is not supported by the configured evaluator.",
        );
        return;
      }

      try {
        const result = await this.#criticalExtensionEvaluator.evaluate(extension, context);
        if (!result || typeof result !== "object" || typeof result.valid !== "boolean" ||
            (result.reasonCode !== undefined &&
              (typeof result.reasonCode !== "string" || result.reasonCode.length === 0 || result.reasonCode.length > 128))) {
          addIssue(
            "extensions",
            "CRITICAL_EXTENSION_EVALUATION_RESULT_INVALID",
            "The critical extension evaluator returned a malformed result.",
          );
          return;
        }
        if (!result.valid) {
          addIssue(
            "extensions",
            result.reasonCode ?? "CRITICAL_EXTENSION_POLICY_FAILED",
            "A configured critical extension policy was not satisfied.",
          );
          return;
        }
      } catch {
        addIssue(
          "extensions",
          "CRITICAL_EXTENSION_EVALUATION_FAILED",
          "A configured critical extension policy could not be evaluated.",
        );
        return;
      }
    }
    checks.extensions = true;
  }
}
