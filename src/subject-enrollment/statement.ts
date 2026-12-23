import { MajikHash } from "@majikah/majik-signature";
import {
  MajikLicenseConfigurationError,
  MajikLicenseInputError,
  MajikLicensePolicyError,
} from "../core/errors/index.js";
import type { DeterministicCborCodec } from "../core/cbor/types.js";
import { MJKLIC_V1_CBOR_OPTIONS } from "../core/cbor/types.js";
import { toCborValue } from "../core/cbor/value.js";
import { MajikLicenseDraft } from "../core/model/majik-license-draft.js";
import { MAX_SUBJECT_ENROLLMENT_CHALLENGE_AGE_SECONDS } from "../core/types/subject-enrollment.js";
import type {
  SubjectEnrollmentChallengeV1,
  SubjectEnrollmentProofV1,
  SubjectEnrollmentStatementV1,
} from "../core/types/subject-enrollment.js";
import { toLicenseDigest } from "../core/utils/digests.js";
import { buildSignerDescriptorFromBinding } from "../core/utils/signers.js";
import { assertCanonicalTimestamp, assertDenseArray, assertString, cloneAndFreezeJsonObject } from "../core/validation/guards.js";
import { MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN } from "../protocol/v1/canonical.js";
import type { SubjectEnrollmentSigningProvider } from "./types.js";

/** Inputs needed to create the canonical issuer-bound statement for subject-key enrollment. */
export interface BuildSubjectEnrollmentStatementV1Options {
  readonly draft: MajikLicenseDraft;
  readonly challenge: SubjectEnrollmentChallengeV1;
  readonly subjectId: string;
  readonly keyFingerprint: string;
  readonly requiredAlgorithms: readonly string[];
  readonly provedAt: string;
  readonly cbor: DeterministicCborCodec;
}

/** Reconstruct the enrollment statement from an immutable draft and its exact public-key binding. */
export function buildSubjectEnrollmentStatementV1(
  options: BuildSubjectEnrollmentStatementV1Options,
): SubjectEnrollmentStatementV1 {
  const { draft, challenge, subjectId, keyFingerprint, requiredAlgorithms, provedAt, cbor } = options;
  if (!(draft instanceof MajikLicenseDraft)) {
    throw new MajikLicenseInputError("A validated MajikLicenseDraft is required for subject enrollment");
  }
  if (!cbor || typeof cbor.encode !== "function") {
    throw new MajikLicenseConfigurationError("Subject enrollment requires a deterministic-CBOR codec");
  }
  assertString(subjectId, "subjectEnrollment.subjectId", 256);
  assertString(keyFingerprint, "subjectEnrollment.keyFingerprint", 256);
  if (!challenge || typeof challenge !== "object") {
    throw new MajikLicenseInputError("Subject enrollment challenge is malformed");
  }
  assertString(challenge.challengeId, "subjectEnrollmentChallenge.challengeId", 256);
  if (!(challenge.nonce instanceof Uint8Array) || challenge.nonce.byteLength !== 32) {
    throw new MajikLicenseInputError("Subject enrollment challenge must contain a 32-byte nonce");
  }
  assertDenseArray<string>(
    requiredAlgorithms,
    "subjectEnrollment.requiredAlgorithms",
    32,
    1,
  );
  for (let index = 0; index < requiredAlgorithms.length; index += 1) {
    const algorithm = requiredAlgorithms[index];
    assertString(algorithm, "subjectEnrollment.requiredAlgorithms[" + index + "]", 128);
  }
  if (new Set(requiredAlgorithms).size !== requiredAlgorithms.length) {
    throw new MajikLicenseInputError("Subject enrollment algorithm set must be unique");
  }
  assertCanonicalTimestamp(challenge.issuedAt, "subjectEnrollmentChallenge.issuedAt");
  assertCanonicalTimestamp(challenge.expiresAt, "subjectEnrollmentChallenge.expiresAt");
  assertCanonicalTimestamp(provedAt, "subjectEnrollmentProof.provedAt");

  const challengeStart = Date.parse(challenge.issuedAt);
  const challengeEnd = Date.parse(challenge.expiresAt);
  const proofTime = Date.parse(provedAt);
  const payload = draft.payload;
  const notBefore = payload.validity.notBefore ?? payload.validity.issuedAt;
  if (challengeEnd <= challengeStart ||
      challengeEnd - challengeStart > 300_000 ||
      challengeStart < Date.parse(payload.validity.issuedAt) ||
      challengeStart < Date.parse(notBefore) ||
      (payload.validity.expiresAt !== undefined &&
        challengeEnd > Date.parse(payload.validity.expiresAt)) ||
      proofTime < challengeStart || proofTime >= challengeEnd) {
    throw new MajikLicenseInputError("Subject enrollment timestamps are outside the challenge or license window");
  }

  const subject = payload.subjects.find((candidate) => candidate.subjectId === subjectId);
  if (!subject) throw new MajikLicensePolicyError("Subject is not present in the enrollment draft");
  const matches = (subject.keyBindings ?? []).filter((binding) =>
    binding.fingerprint === keyFingerprint,
  );
  if (matches.length !== 1) {
    throw new MajikLicensePolicyError("Enrollment requires exactly one matching subject key binding");
  }
  const binding = matches[0];
  if (!binding) throw new MajikLicensePolicyError("Subject key binding is missing");
  if (binding.enrolledAt !== undefined || binding.enrollmentProofId !== undefined) {
    throw new MajikLicensePolicyError(
      "Draft enrollment provenance must not be supplied by the caller",
    );
  }

  const canonicalAlgorithms = [...requiredAlgorithms].sort();
  const descriptor = buildSignerDescriptorFromBinding(binding, canonicalAlgorithms);
  if (!descriptor.success) {
    throw new MajikLicensePolicyError(
      "Subject key binding must contain the complete exact enrollment algorithm set",
    );
  }
  const canonicalKeys = [...descriptor.descriptor.keys].sort((left, right) =>
    left.algorithmId < right.algorithmId ? -1 : left.algorithmId > right.algorithmId ? 1 : 0,
  );
  const keySetBytes = cbor.encode(
    toCborValue(canonicalKeys, "subjectEnrollment.keySet"),
    MJKLIC_V1_CBOR_OPTIONS,
  );
  if (!(keySetBytes instanceof Uint8Array) || keySetBytes.byteLength === 0) {
    throw new MajikLicenseInputError("Subject enrollment key set did not encode to canonical CBOR bytes");
  }
  const audienceSet = [...payload.audience].sort();
  return Object.freeze({
    protocolVersion: 1,
    payloadSchemaVersion: 1,
    containerVersion: 1,
    purpose: "enroll-license-subject-key",
    licenseId: payload.licenseId,
    issuerId: payload.issuer.issuerId,
    issuerKeyId: payload.issuer.keyId,
    audiences: Object.freeze(audienceSet),
    subjectId,
    subjectKeyFingerprint: keyFingerprint,
    subjectKeySetDigest: toLicenseDigest(MajikHash.digest(keySetBytes).toJSON()),
    requiredAlgorithms: Object.freeze(canonicalAlgorithms),
    challengeId: challenge.challengeId,
    nonce: Uint8Array.from(challenge.nonce),
    challengeIssuedAt: challenge.issuedAt,
    challengeExpiresAt: challenge.expiresAt,
    provedAt,
  });
}

/** Encode the canonical statement with the MJKLIC V1 deterministic-CBOR profile. */
export function encodeSubjectEnrollmentStatementV1(
  statement: SubjectEnrollmentStatementV1,
  cbor: DeterministicCborCodec,
): Uint8Array {
  if (!statement ||
      statement.protocolVersion !== 1 ||
      statement.payloadSchemaVersion !== 1 ||
      statement.containerVersion !== 1 ||
      statement.purpose !== "enroll-license-subject-key") {
    throw new MajikLicenseInputError("Subject enrollment statement must identify MJKLIC V1");
  }
  const bytes = cbor.encode(
    toCborValue(statement, "subjectEnrollmentStatement"),
    MJKLIC_V1_CBOR_OPTIONS,
  );
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw new MajikLicenseInputError("Subject enrollment statement did not encode to canonical CBOR bytes");
  }
  return bytes.slice();
}

/** Signing inputs and provider capability used to create a detached enrollment proof for the exact challenge. */
export interface CreateSubjectEnrollmentProofV1Options
  extends BuildSubjectEnrollmentStatementV1Options {
  readonly signingProvider: SubjectEnrollmentSigningProvider;
  readonly allowExperimental?: boolean;
}

/** Build and sign an enrollment proof without exporting private-key material. */
export async function createSubjectEnrollmentProofV1(
  options: CreateSubjectEnrollmentProofV1Options,
): Promise<SubjectEnrollmentProofV1> {
  if (!options.signingProvider ||
      typeof options.signingProvider.signDetached !== "function") {
    throw new MajikLicenseConfigurationError(
      "Subject enrollment proof creation requires a local SubjectEnrollmentSigningProvider",
    );
  }
  const statement = buildSubjectEnrollmentStatementV1(options);
  const payload = encodeSubjectEnrollmentStatementV1(statement, options.cbor);
  const signature = await options.signingProvider.signDetached({
    payload,
    domain: MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN,
    requiredAlgorithms: statement.requiredAlgorithms,
    ...(options.allowExperimental === true ? { allowExperimental: true } : {}),
    timestamp: options.provedAt,
    validUntil: options.challenge.expiresAt,
  });
  return Object.freeze({
    challenge: Object.freeze({
      challengeId: options.challenge.challengeId,
      nonce: Uint8Array.from(options.challenge.nonce),
      issuedAt: options.challenge.issuedAt,
      expiresAt: options.challenge.expiresAt,
    }),
    provedAt: options.provedAt,
    signature: cloneAndFreezeJsonObject(signature, 16, "subjectEnrollment.signature"),
  });
}
