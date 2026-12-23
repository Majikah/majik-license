import type { AlgorithmId } from "./algorithm.js";
import type {
  AudienceId,
  IsoDateTime,
  IssuerId,
  KeyFingerprint,
  KeyId,
  LicenseId,
  SubjectId,
  JsonObject,
} from "./common.js";
import type { LicenseDigest } from "./proofs.js";

/** V1 protocol ceiling. Hosts may use shorter enrollment challenges. */
export const MAX_SUBJECT_ENROLLMENT_CHALLENGE_AGE_SECONDS = 300;

export interface SubjectEnrollmentChallengeV1 {
  readonly challengeId: string;
  /** Exactly 32 cryptographically random bytes. */
  readonly nonce: Uint8Array;
  readonly issuedAt: IsoDateTime;
  readonly expiresAt: IsoDateTime;
}

export interface SubjectEnrollmentProofV1 {
  readonly challenge: SubjectEnrollmentChallengeV1;
  readonly provedAt: IsoDateTime;
  /** One detached Majik Signature V2 record, never a license envelope. */
  readonly signature: JsonObject;
}

export interface SubjectEnrollmentProofInputV1 {
  readonly subjectId: SubjectId;
  readonly keyFingerprint: KeyFingerprint;
  readonly proof: SubjectEnrollmentProofV1;
}

export interface SubjectEnrollmentStatementV1 {
  readonly protocolVersion: 1;
  readonly payloadSchemaVersion: 1;
  readonly containerVersion: 1;
  readonly purpose: "enroll-license-subject-key";
  readonly licenseId: LicenseId;
  readonly issuerId: IssuerId;
  readonly issuerKeyId: KeyId;
  /** Exact audience set from the draft, sorted in ordinal order. */
  readonly audiences: readonly AudienceId[];
  readonly subjectId: SubjectId;
  readonly subjectKeyFingerprint: KeyFingerprint;
  /** Digest of the complete canonical, sorted public-key descriptor set. */
  readonly subjectKeySetDigest: LicenseDigest;
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly challengeId: string;
  readonly nonce: Uint8Array;
  readonly challengeIssuedAt: IsoDateTime;
  readonly challengeExpiresAt: IsoDateTime;
  readonly provedAt: IsoDateTime;
}

export interface SubjectEnrollmentChallengeIssueRequest {
  readonly issuerId: IssuerId;
  readonly issuerKeyId: KeyId;
  readonly licenseId: LicenseId;
  readonly audiences: readonly AudienceId[];
  readonly subjectId: SubjectId;
  readonly subjectKeyFingerprint: KeyFingerprint;
  readonly subjectKeySetDigest: LicenseDigest;
  readonly requiredAlgorithms: readonly AlgorithmId[];
  /** Trusted issuer-service time used as the challenge issuedAt. */
  readonly now: IsoDateTime;
}

export interface SubjectEnrollmentChallengeConsumptionRequest
  extends Omit<SubjectEnrollmentChallengeIssueRequest, "now"> {
  readonly challenge: SubjectEnrollmentChallengeV1;
  readonly provedAt: IsoDateTime;
  /** Trusted issuer-service time when the detached proof was verified and consumed. */
  readonly consumedAt: IsoDateTime;
  /** Digest of the complete detached signature record that was verified. */
  readonly proofDigest: LicenseDigest;
}

export type SubjectEnrollmentChallengeConsumptionResult =
  | { readonly status: "consumed"; readonly consumedAt: IsoDateTime }
  /** Returns the original persisted consumedAt for the exact same proof digest/context while fresh. */
  | { readonly status: "already-consumed"; readonly consumedAt: IsoDateTime }
  | { readonly status: "challenge-not-found" }
  | { readonly status: "challenge-expired" }
  | { readonly status: "challenge-binding-mismatch" }
  | { readonly status: "replay-detected" };

/**
 * Host-owned durable challenge state for issuance-time subject enrollment.
 * Production implementations must share state across workers and atomically
 * compare the complete context before consuming a verified proof. Use the
 * authoritative storage clock as well as consumedAt; do not rely solely on
 * the caller timestamp to decide whether the challenge is still fresh.
 */
export interface SubjectEnrollmentStateProvider {
  /** Create and persist a short-lived challenge bound to the issuer, license, audience set, subject, public key set, and required algorithms. */
  issueChallenge(
    request: SubjectEnrollmentChallengeIssueRequest,
  ): Promise<SubjectEnrollmentChallengeV1>;
  /** Atomically consume the previously issued challenge after proof verification; prevent reuse with different proof or context. */
  consumeChallenge(
    request: SubjectEnrollmentChallengeConsumptionRequest,
  ): Promise<SubjectEnrollmentChallengeConsumptionResult>;
}
