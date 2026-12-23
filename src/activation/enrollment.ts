import { MajikHash } from "@majikah/majik-signature";
import {
  MajikLicenseConfigurationError,
  MajikLicenseInputError,
  MajikLicensePolicyError,
} from "../core/errors/index.js";
import { MajikLicense } from "../core/model/majik-license.js";
import { MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS } from "../core/types/activation.js";
import type { DeterministicCborCodec } from "../core/cbor/types.js";
import { MJKLIC_V1_CBOR_OPTIONS } from "../core/cbor/types.js";
import { toCborValue } from "../core/cbor/value.js";
import type {
  ActivationAuthorityDescriptor,
  ActivationRecipientKeyProofStatementV1,
} from "../core/types/activation.js";
import type { IsoDateTime, JsonObject } from "../core/types/common.js";
import type { LicenseDigest } from "../core/types/proofs.js";
import type { PublicKeyDescriptor, SubjectKeyBinding } from "../core/types/key.js";
import { toLicenseDigest, equalLicenseDigests } from "../core/utils/digests.js";
import { buildSignerDescriptorFromBinding } from "../core/utils/signers.js";
import {
  assertCanonicalTimestamp,
  assertDenseArray,
  assertExactKeys,
  assertNoUndefinedFields,
  assertPlainRecord,
  assertString,
  requireString,
  requireCanonicalTimestamp,
  cloneAndFreezeJsonObject,
} from "../core/validation/guards.js";
import { equalStringSets, hasUniqueStrings } from "../core/utils/collections.js";
import { MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN } from "../protocol/v1/canonical.js";
import type {
  ActivationChallengeV1,
  ActivationEnrollmentSigningProvider,
  ActivationRecipientKeyProofV1,
} from "./types.js";
import type { MajikSignatureAdapter } from "../adapters/majik-signature/types.js";

const BINDING_KEYS = Object.freeze(["fingerprint", "keys", "enrolledAt", "enrollmentProofId"]);
const PUBLIC_KEY_KEYS = Object.freeze(["keyId", "algorithmId", "encoding", "publicKey"]);
const CHALLENGE_KEYS = Object.freeze([
  "challengeId",
  "issuedAt",
  "expiresAt",
  "seatReference",
  "activationScope",
  "recipientKeyFingerprint",
  "recipientKeyEnrollment",
  "nonce",
  "recipientKeyBindingDigest",
  "recipientKeyAlgorithms",
]);

function canonicalAlgorithms(binding: SubjectKeyBinding): readonly string[] {
  if (!Array.isArray(binding.keys) || binding.keys.length === 0 || binding.keys.length > 32) {
    throw new MajikLicenseInputError("Activation recipient key binding must contain 1 to 32 public keys");
  }
  const algorithms = binding.keys.map((key: PublicKeyDescriptor) => key.algorithmId);
  if (!hasUniqueStrings(algorithms)) {
    throw new MajikLicenseInputError("Activation recipient key binding contains duplicate algorithms");
  }
  return Object.freeze([...algorithms].sort());
}

function detachBinding(input: SubjectKeyBinding): SubjectKeyBinding {
  const binding = assertPlainRecord(input, "activationEnrollment.recipientKeyBinding");
  assertExactKeys(binding, BINDING_KEYS, "activationEnrollment.recipientKeyBinding");
  assertNoUndefinedFields(binding, "activationEnrollment.recipientKeyBinding");
  const fingerprint = requireString(
    binding.fingerprint,
    "activationEnrollment.recipientKeyBinding.fingerprint",
    256,
  );
  if (!Array.isArray(binding.keys) || binding.keys.length < 1 || binding.keys.length > 32) {
    throw new MajikLicenseInputError("Activation recipient key binding must contain 1 to 32 public keys");
  }
  assertDenseArray<unknown>(binding.keys, "activationEnrollment.recipientKeyBinding.keys", 32, 1);
  const keys = binding.keys.map((value, index) => {
    const field = "activationEnrollment.recipientKeyBinding.keys[" + index + "]";
    const key = assertPlainRecord(value, field);
    assertExactKeys(key, PUBLIC_KEY_KEYS, field);
    assertNoUndefinedFields(key, field);
    const keyId = requireString(key.keyId, field + ".keyId", 256);
    const algorithmId = requireString(key.algorithmId, field + ".algorithmId", 128);
    const publicKey = requireString(key.publicKey, field + ".publicKey", 8192);
    if (
      keyId !== algorithmId ||
      key.encoding !== "base64url" ||
      !/^[A-Za-z0-9_-]+$/.test(publicKey) ||
      publicKey.length % 4 === 1
    ) {
      throw new MajikLicenseInputError("Activation recipient public-key descriptor is not canonical");
    }
    return Object.freeze({
      keyId,
      algorithmId,
      encoding: "base64url" as const,
      publicKey,
    });
  });
  const detached: SubjectKeyBinding = Object.freeze({
    fingerprint,
    keys: Object.freeze(keys),
    ...(binding.enrolledAt !== undefined
      ? { enrolledAt: requireCanonicalTimestamp(binding.enrolledAt, "activationEnrollment.enrolledAt") }
      : {}),
    ...(binding.enrollmentProofId !== undefined
      ? { enrollmentProofId: requireString(binding.enrollmentProofId, "activationEnrollment.enrollmentProofId", 256) }
      : {}),
  });
  const algorithms = canonicalAlgorithms(detached);
  const descriptor = buildSignerDescriptorFromBinding(detached, algorithms);
  if (!descriptor.success) {
    throw new MajikLicenseInputError("Activation recipient key binding has invalid or incomplete public descriptors");
  }
  return detached;
}

function detachFirstTimeChallenge(input: unknown): Extract<
  ActivationChallengeV1,
  { readonly recipientKeyEnrollment: "first-time" }
> {
  const challenge = assertPlainRecord(input, "activationEnrollment.challenge");
  assertExactKeys(challenge, CHALLENGE_KEYS, "activationEnrollment.challenge");
  assertNoUndefinedFields(challenge, "activationEnrollment.challenge");
  if (challenge.recipientKeyEnrollment !== "first-time") {
    throw new MajikLicenseInputError("Activation enrollment requires a first-time challenge");
  }
  const challengeId = requireString(challenge.challengeId, "activationEnrollment.challenge.challengeId", 256);
  const issuedAt = requireCanonicalTimestamp(challenge.issuedAt, "activationEnrollment.challenge.issuedAt");
  const expiresAt = requireCanonicalTimestamp(challenge.expiresAt, "activationEnrollment.challenge.expiresAt");
  const recipientKeyFingerprint = requireString(
    challenge.recipientKeyFingerprint,
    "activationEnrollment.challenge.recipientKeyFingerprint",
    256,
  );
  if (!(challenge.nonce instanceof Uint8Array) || challenge.nonce.byteLength !== 32) {
    throw new MajikLicenseInputError("First-time activation challenge must contain exactly 32 nonce bytes");
  }
  const digestRecord = assertPlainRecord(
    challenge.recipientKeyBindingDigest,
    "activationEnrollment.challenge.recipientKeyBindingDigest",
  );
  assertExactKeys(digestRecord, ["algorithm", "value"], "activationEnrollment.challenge.recipientKeyBindingDigest");
  assertNoUndefinedFields(digestRecord, "activationEnrollment.challenge.recipientKeyBindingDigest");
  const recipientKeyBindingDigest: LicenseDigest = Object.freeze({
    algorithm: requireString(digestRecord.algorithm, "activationEnrollment.challenge.recipientKeyBindingDigest.algorithm", 64),
    value: requireString(digestRecord.value, "activationEnrollment.challenge.recipientKeyBindingDigest.value", 256),
  });
  assertDenseArray<unknown>(
    challenge.recipientKeyAlgorithms,
    "activationEnrollment.challenge.recipientKeyAlgorithms",
    32,
    1,
  );
  const recipientKeyAlgorithms = challenge.recipientKeyAlgorithms.map((algorithm, index) =>
    requireString(algorithm, "activationEnrollment.challenge.recipientKeyAlgorithms[" + index + "]", 128),
  );
  if (!hasUniqueStrings(recipientKeyAlgorithms)) {
    throw new MajikLicenseInputError("Activation challenge recipient algorithms must be unique");
  }
  const sortedAlgorithms = [...recipientKeyAlgorithms].sort();
  if (sortedAlgorithms.some((algorithm, index) => algorithm !== recipientKeyAlgorithms[index])) {
    throw new MajikLicenseInputError("Activation challenge recipient algorithms must use canonical sorted order");
  }
  const seatReference = challenge.seatReference === undefined
    ? undefined
    : requireString(challenge.seatReference, "activationEnrollment.challenge.seatReference", 256);
  const activationScope = challenge.activationScope === undefined
    ? undefined
    : requireString(challenge.activationScope, "activationEnrollment.challenge.activationScope", 256);
  return Object.freeze({
    challengeId,
    issuedAt,
    expiresAt,
    ...(seatReference !== undefined ? { seatReference } : {}),
    ...(activationScope !== undefined ? { activationScope } : {}),
    recipientKeyFingerprint,
    recipientKeyEnrollment: "first-time",
    nonce: Uint8Array.from(challenge.nonce),
    recipientKeyBindingDigest,
    recipientKeyAlgorithms: Object.freeze(recipientKeyAlgorithms),
  });
}

function sameChallenge(
  left: Extract<ActivationChallengeV1, { readonly recipientKeyEnrollment: "first-time" }>,
  right: Extract<ActivationChallengeV1, { readonly recipientKeyEnrollment: "first-time" }>,
): boolean {
  if (
    left.challengeId !== right.challengeId ||
    left.issuedAt !== right.issuedAt ||
    left.expiresAt !== right.expiresAt ||
    left.recipientKeyFingerprint !== right.recipientKeyFingerprint ||
    left.seatReference !== right.seatReference ||
    left.activationScope !== right.activationScope ||
    !equalLicenseDigests(left.recipientKeyBindingDigest, right.recipientKeyBindingDigest) ||
    !equalStringSets(left.recipientKeyAlgorithms, right.recipientKeyAlgorithms, { rejectDuplicates: true }) ||
    left.nonce.byteLength !== right.nonce.byteLength
  ) return false;
  return left.nonce.every((byte, index) => byte === right.nonce[index]);
}

function assertEnrollmentEligible(
  license: MajikLicense,
  subjectId: string,
): void {
  if (!(license instanceof MajikLicense) || !license.isFinalized) {
    throw new MajikLicenseInputError("Activation-time enrollment requires a finalized MajikLicense");
  }
  const payload = license.payload;
  if (payload.activationPolicy.mode !== "required") {
    throw new MajikLicensePolicyError("Activation-time first-key enrollment requires activationPolicy required");
  }
  const subject = payload.subjects.find((candidate) => candidate.subjectId === subjectId);
  if (!subject) {
    throw new MajikLicensePolicyError("Activation enrollment subject is not present in the issuer-signed license");
  }
  if ((subject.keyBindings?.length ?? 0) !== 0) {
    throw new MajikLicensePolicyError("Activation-time first-key enrollment is allowed only when the subject has zero issuer-signed key bindings");
  }
  if (payload.acceptancePolicy.mode !== "none") {
    throw new MajikLicensePolicyError("Activation-time enrollment cannot satisfy a recipient acceptance policy");
  }
  if (payload.subjectProofPolicy?.mode !== undefined && payload.subjectProofPolicy.mode !== "none") {
    throw new MajikLicensePolicyError("Activation-time enrollment cannot satisfy a subject proof policy requiring an issuer-pre-enrolled key");
  }
}

function assertChallengeWindow(
  license: MajikLicense,
  challenge: Extract<ActivationChallengeV1, { readonly recipientKeyEnrollment: "first-time" }>,
  provedAt: string,
): void {
  assertCanonicalTimestamp(provedAt, "activationEnrollment.provedAt");
  const issuedAtMs = Date.parse(challenge.issuedAt);
  const expiresAtMs = Date.parse(challenge.expiresAt);
  const proofAtMs = Date.parse(provedAt);
  const payload = license.payload;
  const licenseStart = Math.max(
    Date.parse(payload.validity.issuedAt),
    Date.parse(payload.validity.notBefore ?? payload.validity.issuedAt),
  );
  const licenseExpiry = payload.validity.expiresAt === undefined
    ? undefined
    : Date.parse(payload.validity.expiresAt);
  if (
    expiresAtMs <= issuedAtMs ||
    expiresAtMs - issuedAtMs > MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS * 1_000 ||
    issuedAtMs < licenseStart ||
    (licenseExpiry !== undefined && expiresAtMs > licenseExpiry) ||
    proofAtMs < issuedAtMs ||
    proofAtMs >= expiresAtMs
  ) {
    throw new MajikLicenseInputError("Activation enrollment proof timestamps are outside the challenge or license validity window");
  }
}

/** Compute the digest of the complete canonical sorted public-key descriptor set. */
export function computeActivationRecipientKeyBindingDigestV1(
  input: SubjectKeyBinding,
  cbor: DeterministicCborCodec,
): LicenseDigest {
  if (!cbor || typeof cbor.encode !== "function") {
    throw new MajikLicenseConfigurationError("Activation key-set digest requires deterministic CBOR");
  }
  const binding = detachBinding(input);
  const canonicalKeys = [...binding.keys].sort((left, right) =>
    left.algorithmId < right.algorithmId ? -1 :
      left.algorithmId > right.algorithmId ? 1 :
        left.keyId < right.keyId ? -1 : left.keyId > right.keyId ? 1 : 0,
  );
  const encoded = cbor.encode(
    toCborValue(canonicalKeys, "activationEnrollment.recipientKeySet"),
    MJKLIC_V1_CBOR_OPTIONS,
  );
  if (!(encoded instanceof Uint8Array) || encoded.byteLength === 0) {
    throw new MajikLicenseInputError("Activation recipient key set did not encode to canonical CBOR bytes");
  }
  return toLicenseDigest(MajikHash.digest(encoded).toJSON());
}

/** Inputs used to build a first-time activation enrollment statement bound to a finalized license, subject, authority, public key set, and persisted challenge. */
export interface BuildActivationRecipientKeyProofStatementV1Options {
  readonly license: MajikLicense;
  readonly subjectId: string;
  readonly activationAuthority: ActivationAuthorityDescriptor;
  readonly recipientKeyBinding: SubjectKeyBinding;
  readonly challenge: ActivationChallengeV1;
  readonly provedAt: IsoDateTime;
  readonly cbor: DeterministicCborCodec;
}

/** Reconstruct the recipient proof statement from the finalized license and provider challenge. */
export function buildActivationRecipientKeyProofStatementV1(
/** Inputs used to build a first-time activation enrollment statement bound to a finalized license, subject, authority, public key set, and persisted challenge. */
  options: BuildActivationRecipientKeyProofStatementV1Options,
): ActivationRecipientKeyProofStatementV1 {
  const {
    license,
    subjectId,
    activationAuthority,
    recipientKeyBinding: inputBinding,
    challenge: inputChallenge,
    provedAt,
    cbor,
  } = options;
  if (!cbor || typeof cbor.encode !== "function") {
    throw new MajikLicenseConfigurationError("Activation enrollment requires a deterministic-CBOR codec");
  }
  assertString(subjectId, "activationEnrollment.subjectId", 256);
  assertEnrollmentEligible(license, subjectId);
  const authority = assertPlainRecord(activationAuthority, "activationEnrollment.activationAuthority");
  assertExactKeys(authority, ["authorityId", "keyId"], "activationEnrollment.activationAuthority");
  assertNoUndefinedFields(authority, "activationEnrollment.activationAuthority");
  const authorityId = requireString(authority.authorityId, "activationEnrollment.activationAuthority.authorityId", 256);
  const authorityKeyId = requireString(authority.keyId, "activationEnrollment.activationAuthority.keyId", 256);
  const binding = detachBinding(inputBinding);
  if (binding.enrolledAt !== undefined || binding.enrollmentProofId !== undefined) {
    throw new MajikLicensePolicyError("First-time activation binding must not claim issuer enrollment provenance");
  }
  const algorithms = canonicalAlgorithms(binding);
  const candidateDigest = computeActivationRecipientKeyBindingDigestV1(binding, cbor);
  const challenge = detachFirstTimeChallenge(inputChallenge);
  if (
    challenge.recipientKeyFingerprint !== binding.fingerprint ||
    !equalLicenseDigests(challenge.recipientKeyBindingDigest, candidateDigest) ||
    !equalStringSets(challenge.recipientKeyAlgorithms, algorithms, { rejectDuplicates: true }) ||
    challenge.recipientKeyAlgorithms.some((algorithm, index) => algorithm !== algorithms[index])
  ) {
    throw new MajikLicensePolicyError("Activation challenge does not bind the complete proposed recipient key set");
  }
  assertChallengeWindow(license, challenge, provedAt);
  const payload = license.payload;
  const digest = toLicenseDigest(MajikHash.digest(license.toBytes()).toJSON());
  return Object.freeze({
    protocolVersion: 1,
    payloadSchemaVersion: 1,
    containerVersion: 1,
    purpose: "enroll-recipient-key-at-activation",
    licenseId: payload.licenseId,
    finalizedLicenseDigest: digest,
    issuerId: payload.issuer.issuerId,
    activationAuthority: Object.freeze({ authorityId, keyId: authorityKeyId }),
    subjectId,
    recipientKeyFingerprint: binding.fingerprint,
    recipientKeyBindingDigest: candidateDigest,
    requiredAlgorithms: Object.freeze([...algorithms]),
    challengeId: challenge.challengeId,
    nonce: Uint8Array.from(challenge.nonce),
    challengeIssuedAt: challenge.issuedAt,
    challengeExpiresAt: challenge.expiresAt,
    provedAt,
  });
}

function validateActivationRecipientKeyProofStatement(
  input: unknown,
): ActivationRecipientKeyProofStatementV1 {
  const field = "activationRecipientKeyProofStatement";
  const record = assertPlainRecord(input, field);
  assertExactKeys(record, [
    "protocolVersion",
    "payloadSchemaVersion",
    "containerVersion",
    "purpose",
    "licenseId",
    "finalizedLicenseDigest",
    "issuerId",
    "activationAuthority",
    "subjectId",
    "recipientKeyFingerprint",
    "recipientKeyBindingDigest",
    "requiredAlgorithms",
    "challengeId",
    "nonce",
    "challengeIssuedAt",
    "challengeExpiresAt",
    "provedAt",
  ], field);
  assertNoUndefinedFields(record, field);
  if (
    record.protocolVersion !== 1 ||
    record.payloadSchemaVersion !== 1 ||
    record.containerVersion !== 1 ||
    record.purpose !== "enroll-recipient-key-at-activation"
  ) {
    throw new MajikLicenseInputError("Activation recipient proof statement has an unsupported protocol version or purpose");
  }
  const licenseId = requireString(record.licenseId, field + ".licenseId", 256);
  const issuerId = requireString(record.issuerId, field + ".issuerId", 256);
  const subjectId = requireString(record.subjectId, field + ".subjectId", 256);
  const recipientKeyFingerprint = requireString(record.recipientKeyFingerprint, field + ".recipientKeyFingerprint", 256);
  const challengeId = requireString(record.challengeId, field + ".challengeId", 256);
  const challengeIssuedAt = requireCanonicalTimestamp(record.challengeIssuedAt, field + ".challengeIssuedAt");
  const challengeExpiresAt = requireCanonicalTimestamp(record.challengeExpiresAt, field + ".challengeExpiresAt");
  const provedAt = requireCanonicalTimestamp(record.provedAt, field + ".provedAt");
  if (!(record.nonce instanceof Uint8Array) || record.nonce.byteLength !== 32) {
    throw new MajikLicenseInputError("Activation recipient proof statement must contain exactly 32 nonce bytes");
  }
  const authority = assertPlainRecord(record.activationAuthority, field + ".activationAuthority");
  assertExactKeys(authority, ["authorityId", "keyId"], field + ".activationAuthority");
  assertNoUndefinedFields(authority, field + ".activationAuthority");
  const activationAuthority: ActivationAuthorityDescriptor = Object.freeze({
    authorityId: requireString(authority.authorityId, field + ".activationAuthority.authorityId", 256),
    keyId: requireString(authority.keyId, field + ".activationAuthority.keyId", 256),
  });
  const readDigest = (value: unknown, digestField: string): LicenseDigest => {
    const digest = assertPlainRecord(value, digestField);
    assertExactKeys(digest, ["algorithm", "value"], digestField);
    assertNoUndefinedFields(digest, digestField);
    return Object.freeze({
      algorithm: requireString(digest.algorithm, digestField + ".algorithm", 64),
      value: requireString(digest.value, digestField + ".value", 256),
    });
  };
  const finalizedLicenseDigest = readDigest(record.finalizedLicenseDigest, field + ".finalizedLicenseDigest");
  const recipientKeyBindingDigest = readDigest(record.recipientKeyBindingDigest, field + ".recipientKeyBindingDigest");
  assertDenseArray<unknown>(record.requiredAlgorithms, field + ".requiredAlgorithms", 32, 1);
  const requiredAlgorithms = record.requiredAlgorithms.map((value, index) =>
    requireString(value, field + ".requiredAlgorithms[" + index + "]", 128),
  );
  if (!hasUniqueStrings(requiredAlgorithms)) {
    throw new MajikLicenseInputError("Activation recipient proof algorithm list contains duplicates");
  }
  const sortedAlgorithms = [...requiredAlgorithms].sort();
  if (sortedAlgorithms.some((algorithm, index) => algorithm !== requiredAlgorithms[index])) {
    throw new MajikLicenseInputError("Activation recipient proof algorithms must use canonical sorted order");
  }
  const issuedAtMs = Date.parse(challengeIssuedAt);
  const expiresAtMs = Date.parse(challengeExpiresAt);
  const provedAtMs = Date.parse(provedAt);
  if (
    expiresAtMs <= issuedAtMs ||
    expiresAtMs - issuedAtMs > MAX_ACTIVATION_ENROLLMENT_CHALLENGE_AGE_SECONDS * 1_000 ||
    provedAtMs < issuedAtMs ||
    provedAtMs >= expiresAtMs
  ) {
    throw new MajikLicenseInputError("Activation recipient proof statement timestamps are outside the challenge window");
  }
  return Object.freeze({
    protocolVersion: 1,
    payloadSchemaVersion: 1,
    containerVersion: 1,
    purpose: "enroll-recipient-key-at-activation",
    licenseId,
    finalizedLicenseDigest,
    issuerId,
    activationAuthority,
    subjectId,
    recipientKeyFingerprint,
    recipientKeyBindingDigest,
    requiredAlgorithms: Object.freeze(requiredAlgorithms),
    challengeId,
    nonce: Uint8Array.from(record.nonce),
    challengeIssuedAt,
    challengeExpiresAt,
    provedAt,
  });
}

/** Encode the canonical activation-enrollment statement with the V1 deterministic-CBOR profile. */
export function encodeActivationRecipientKeyProofStatementV1(
  statement: ActivationRecipientKeyProofStatementV1,
  cbor: DeterministicCborCodec,
): Uint8Array {
  if (!cbor || typeof cbor.encode !== "function") {
    throw new MajikLicenseConfigurationError("Activation recipient proof encoding requires deterministic CBOR");
  }
  const canonicalStatement = validateActivationRecipientKeyProofStatement(statement);
  const bytes = cbor.encode(
    toCborValue(canonicalStatement, "activationRecipientKeyProofStatement"),
    MJKLIC_V1_CBOR_OPTIONS,
  );
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw new MajikLicenseInputError("Activation recipient proof statement did not encode to canonical CBOR bytes");
  }
  return bytes.slice();
}

/** Local signing capability and policy used to create the transient activation-time recipient proof. */
export interface CreateActivationRecipientKeyProofV1Options
/** Inputs used to build a first-time activation enrollment statement bound to a finalized license, subject, authority, public key set, and persisted challenge. */
  extends BuildActivationRecipientKeyProofStatementV1Options {
  readonly signingProvider: ActivationEnrollmentSigningProvider;
  readonly allowExperimental?: boolean;
}

/** Sign a fresh activation-enrollment proof through a local key handle without exporting private material. */
export async function createActivationRecipientKeyProofV1(
/** Local signing capability and policy used to create the transient activation-time recipient proof. */
  options: CreateActivationRecipientKeyProofV1Options,
): Promise<ActivationRecipientKeyProofV1> {
  if (!options.signingProvider || typeof options.signingProvider.signDetached !== "function") {
    throw new MajikLicenseConfigurationError("Activation proof creation requires a local ActivationEnrollmentSigningProvider");
  }
  const challenge = detachFirstTimeChallenge(options.challenge);
  const statement = buildActivationRecipientKeyProofStatementV1(options);
  const payload = encodeActivationRecipientKeyProofStatementV1(statement, options.cbor);
  const signature = await options.signingProvider.signDetached({
    payload,
    domain: MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN,
    requiredAlgorithms: statement.requiredAlgorithms,
    ...(options.allowExperimental === true ? { allowExperimental: true } : {}),
    timestamp: options.provedAt,
    validUntil: challenge.expiresAt,
  });
  return Object.freeze({
    challenge,
    provedAt: options.provedAt,
    signature: cloneAndFreezeJsonObject(signature, 16, "activationRecipientKeyProof.signature"),
  });
}

/** Trusted activation-host context and persisted challenge required to verify a transient first-key proof. */
export interface VerifyActivationRecipientKeyProofV1Options
/** Inputs used to build a first-time activation enrollment statement bound to a finalized license, subject, authority, public key set, and persisted challenge. */
  extends Omit<BuildActivationRecipientKeyProofStatementV1Options, "challenge" | "provedAt"> {
  /** The exact provider-issued challenge loaded from trusted activation state. */
  readonly expectedChallenge: ActivationChallengeV1;
  readonly proof: ActivationRecipientKeyProofV1;
  readonly signatureAdapter: MajikSignatureAdapter;
  /** Trusted activation-host time, not a client-supplied timestamp. */
  readonly now: IsoDateTime;
  readonly allowExperimental?: boolean;
}

/**
 * Verify the transient proof on the activation-authority host before it signs
 * ActivationReceiptV1. The expected challenge must come from persisted state.
 */
export async function verifyActivationRecipientKeyProofV1(
/** Trusted activation-host context and persisted challenge required to verify a transient first-key proof. */
  options: VerifyActivationRecipientKeyProofV1Options,
): Promise<boolean> {
  try {
    if (!options.signatureAdapter ||
        typeof options.signatureAdapter.resolveAlgorithms !== "function" ||
        typeof options.signatureAdapter.verifyDetached !== "function") {
      return false;
    }
    assertCanonicalTimestamp(options.now, "activationEnrollment.now");
    const expectedChallenge = detachFirstTimeChallenge(options.expectedChallenge);
    const suppliedProof = assertPlainRecord(options.proof, "activationRecipientKeyProof");
    assertExactKeys(suppliedProof, ["challenge", "provedAt", "signature"], "activationRecipientKeyProof");
    assertNoUndefinedFields(suppliedProof, "activationRecipientKeyProof");
    const suppliedChallenge = detachFirstTimeChallenge(suppliedProof.challenge);
    if (!sameChallenge(suppliedChallenge, expectedChallenge)) return false;
    const provedAt = requireCanonicalTimestamp(suppliedProof.provedAt, "activationRecipientKeyProof.provedAt");
    const statement = buildActivationRecipientKeyProofStatementV1({
      license: options.license,
      subjectId: options.subjectId,
      activationAuthority: options.activationAuthority,
      recipientKeyBinding: options.recipientKeyBinding,
      challenge: expectedChallenge,
      provedAt,
      cbor: options.cbor,
    });
    const nowMs = Date.parse(options.now);
    if (
      nowMs < Date.parse(expectedChallenge.issuedAt) ||
      nowMs >= Date.parse(expectedChallenge.expiresAt) ||
      Date.parse(provedAt) > nowMs
    ) return false;
    const algorithms = statement.requiredAlgorithms;
    const resolved = options.signatureAdapter.resolveAlgorithms({
      requested: algorithms,
      allowExperimental: options.allowExperimental === true,
    });
    if (!equalStringSets(algorithms, resolved.algorithmIds, { rejectDuplicates: true })) return false;
    const binding = detachBinding(options.recipientKeyBinding);
    const signerResult = buildSignerDescriptorFromBinding(binding, algorithms);
    if (!signerResult.success) return false;
    const encoded = encodeActivationRecipientKeyProofStatementV1(statement, options.cbor);
    const signature = cloneAndFreezeJsonObject(
      suppliedProof.signature,
      16,
      "activationRecipientKeyProof.signature",
    );
    return await options.signatureAdapter.verifyDetached({
      record: signature,
      payload: encoded,
      domain: MJKLIC_V1_ACTIVATION_ENROLLMENT_DOMAIN,
      requiredAlgorithms: algorithms,
      expectedSigner: signerResult.descriptor,
      allowExperimental: options.allowExperimental === true,
      expectedTimestamp: provedAt,
      expectedValidUntil: expectedChallenge.expiresAt,
      now: options.now,
    });
  } catch {
    return false;
  }
}
