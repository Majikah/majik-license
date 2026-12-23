import { MajikHash, MajikSignatureEnvelopeV2 } from "@majikah/majik-signature";
import { MajikLicenseInputError, MajikLicensePolicyError } from "../core/errors/index.js";
import type { DeterministicCborCodec } from "../core/cbor/types.js";
import { MJKLIC_V1_CBOR_OPTIONS } from "../core/cbor/types.js";
import { toCborValue } from "../core/cbor/value.js";
import { assertCanonicalTimestamp } from "../core/validation/guards.js";
import type { MajikLicense } from "../core/model/majik-license.js";
import type { SubjectSessionChallengeV1, SubjectSessionProofStatementV1 } from "../core/types/subject-proof.js";
import { toLicenseDigest } from "../core/utils/digests.js";
import { DeterministicCborV1PayloadCanonicalizer } from "../protocol/v1/canonical.js";

/** Inputs used to bind a subject-session proof to a finalized license, challenge, audience, and authenticated subject. */
export interface BuildSubjectSessionProofStatementOptions {
  readonly license: MajikLicense;
  readonly challenge: SubjectSessionChallengeV1;
  readonly subjectId: string;
  readonly audience: string;
  readonly provedAt: string;
  readonly cbor: DeterministicCborCodec;
}

/** Reconstruct the statement inputs from the immutable license and provider-issued challenge. */
export function buildSubjectSessionProofStatement(
  options: BuildSubjectSessionProofStatementOptions,
): SubjectSessionProofStatementV1 {
  const { license, challenge, subjectId, audience, provedAt, cbor } = options;
  if (!license || !license.isFinalized) {
    throw new MajikLicensePolicyError("A finalized license is required for a subject session proof");
  }
  if (license.payload.subjectProofPolicy?.mode !== "session") {
    throw new MajikLicensePolicyError("The signed license does not require subject session proof");
  }
  if (!cbor || typeof cbor.encode !== "function") {
    throw new MajikLicenseInputError("A deterministic-CBOR codec is required");
  }
  if (typeof subjectId !== "string" || subjectId.length === 0 ||
      typeof audience !== "string" || audience.length === 0) {
    throw new MajikLicenseInputError("Subject ID and audience are required for a session proof");
  }
  if (!challenge || typeof challenge.challengeId !== "string" ||
      challenge.challengeId.length === 0 || !(challenge.nonce instanceof Uint8Array) ||
      challenge.nonce.byteLength !== 32) {
    throw new MajikLicenseInputError("Subject session challenge is malformed");
  }
  assertCanonicalTimestamp(challenge.issuedAt, "subjectSessionChallenge.issuedAt");
  assertCanonicalTimestamp(challenge.expiresAt, "subjectSessionChallenge.expiresAt");
  assertCanonicalTimestamp(provedAt, "subjectSessionProof.provedAt");
  if (Date.parse(challenge.expiresAt) <= Date.parse(challenge.issuedAt) ||
      Date.parse(provedAt) < Date.parse(challenge.issuedAt) ||
      Date.parse(provedAt) >= Date.parse(challenge.expiresAt)) {
    throw new MajikLicenseInputError("Subject session proof timestamps are outside the challenge window");
  }

  const subject = license.payload.subjects.find((candidate) => candidate.subjectId === subjectId);
  if (!subject) throw new MajikLicensePolicyError("Subject is not licensed by this document");
  if (!license.payload.audience.includes(audience)) {
    throw new MajikLicensePolicyError("Audience is not granted by this license");
  }
  const bindings = subject.keyBindings ?? [];
  if (bindings.length !== 1) {
    throw new MajikLicensePolicyError("Session proof requires exactly one issuer-authenticated subject key binding");
  }
  const binding = bindings[0];
  if (!binding) throw new MajikLicensePolicyError("Subject key binding is missing");

  const envelope = MajikSignatureEnvelopeV2.fromJSON(license.document.proofs.signatureEnvelope);
  const issuerRecords = envelope.signatures.filter(
    (record) => record.signerId === license.payload.issuer.signerId,
  );
  if (issuerRecords.length !== 1) {
    throw new MajikLicensePolicyError("License must contain exactly one issuer signature record");
  }
  const issuerRecord = issuerRecords[0];
  if (!issuerRecord) throw new MajikLicensePolicyError("Issuer signature record is missing");
  const requiredAlgorithms = Array.from(issuerRecord.algorithms);
  if (requiredAlgorithms.length === 0 || new Set(requiredAlgorithms).size !== requiredAlgorithms.length) {
    throw new MajikLicensePolicyError("Issuer-required algorithm set is malformed");
  }

  const canonicalPayload = new DeterministicCborV1PayloadCanonicalizer(cbor).encode(license.payload);
  const payloadDigest = toLicenseDigest(MajikHash.digest(canonicalPayload).toJSON());
  const finalizedLicenseDigest = toLicenseDigest(MajikHash.digest(license.toBytes()).toJSON());

  return Object.freeze({
    protocolVersion: 1,
    payloadSchemaVersion: 1,
    containerVersion: 1,
    purpose: "prove-license-session",
    licenseId: license.payload.licenseId,
    issuerId: license.payload.issuer.issuerId,
    issuerKeyId: license.payload.issuer.keyId,
    finalizedLicenseDigest,
    payloadDigest,
    audience,
    subjectId,
    subjectKeyFingerprint: binding.fingerprint,
    requiredAlgorithms: Object.freeze(requiredAlgorithms),
    challengeId: challenge.challengeId,
    nonce: Uint8Array.from(challenge.nonce),
    challengeIssuedAt: challenge.issuedAt,
    challengeExpiresAt: challenge.expiresAt,
    provedAt,
  });
}

/** Encode a session statement using the same V1 deterministic-CBOR data model as the verifier. */
export function encodeSubjectSessionProofStatement(
  statement: SubjectSessionProofStatementV1,
  cbor: DeterministicCborCodec,
): Uint8Array {
  if (!statement || statement.protocolVersion !== 1 ||
      statement.payloadSchemaVersion !== 1 || statement.containerVersion !== 1 ||
      statement.purpose !== "prove-license-session") {
    throw new MajikLicenseInputError("Subject session proof statement must identify MJKLIC V1");
  }
  const bytes = cbor.encode(
    toCborValue(statement, "subjectSessionProofStatement"),
    MJKLIC_V1_CBOR_OPTIONS,
  );
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw new MajikLicenseInputError("Subject session statement did not encode to deterministic CBOR bytes");
  }
  return bytes.slice();
}
