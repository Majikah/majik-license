import { MajikKey } from "@majikah/majik-key";
import type { DeterministicCborCodec } from "../../src/core/cbor/types.js";
import type { MajikLicenseDraft } from "../../src/core/model/majik-license-draft.js";
import type { IssueOptions } from "../../src/core/types/options.js";
import type {
  SubjectEnrollmentChallengeIssueRequest,
  SubjectEnrollmentChallengeV1,
  SubjectEnrollmentChallengeConsumptionRequest,
  SubjectEnrollmentChallengeConsumptionResult,
  SubjectEnrollmentStateProvider,
} from "../../src/core/types/subject-enrollment.js";
import type { SubjectEnrollmentProofInputV1 } from "../../src/core/types/subject-enrollment.js";
import type { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import { MajikSignatureV2Adapter } from "../../src/adapters/majik-signature/majik-signature-v2-adapter.js";
import { createSubjectEnrollmentProofV1 } from "../../src/subject-enrollment/statement.js";

interface StoredChallenge {
  readonly request: SubjectEnrollmentChallengeIssueRequest;
  readonly challenge: SubjectEnrollmentChallengeV1;
  proofDigest?: { readonly algorithm: string; readonly value: string };
  consumedAt?: string;
}

/** Test-only in-memory provider; it is not production replay protection. */
export function createSubjectEnrollmentTestStateProvider(): SubjectEnrollmentStateProvider {
  const challenges = new Map<string, StoredChallenge>();
  let nextId = 0;
  return {
    issueChallenge: async (request) => {
      nextId += 1;
      const issuedAt = request.now;
      const challengeId = "test-subject-enrollment-" + String(nextId);
      const nonce = new Uint8Array(32).fill(nextId & 0xff);
      const issuedChallenge: SubjectEnrollmentChallengeV1 = Object.freeze({
        challengeId,
        nonce: Uint8Array.from(nonce),
        issuedAt,
        expiresAt: new Date(Date.parse(issuedAt) + 60_000).toISOString(),
      });
      const storedChallenge: SubjectEnrollmentChallengeV1 = Object.freeze({
        ...issuedChallenge,
        nonce: Uint8Array.from(issuedChallenge.nonce),
      });
      challenges.set(challengeId, {
        request,
        challenge: storedChallenge,
      });
      return Object.freeze({
        ...issuedChallenge,
        nonce: Uint8Array.from(issuedChallenge.nonce),
      });
    },
    consumeChallenge: async (
      request: SubjectEnrollmentChallengeConsumptionRequest,
    ): Promise<SubjectEnrollmentChallengeConsumptionResult> => {
      const stored = challenges.get(request.challenge.challengeId);
      if (!stored) return { status: "challenge-not-found" };
      const expected = stored.request;
      const consumedAtMs = Date.parse(request.consumedAt);
      const sameContext =
        Number.isFinite(consumedAtMs) &&
        request.issuerId === expected.issuerId &&
        request.issuerKeyId === expected.issuerKeyId &&
        request.licenseId === expected.licenseId &&
        request.audiences.length === expected.audiences.length &&
        request.audiences.every((audience, index) => audience === expected.audiences[index]) &&
        request.subjectId === expected.subjectId &&
        request.subjectKeyFingerprint === expected.subjectKeyFingerprint &&
        request.subjectKeySetDigest.algorithm === expected.subjectKeySetDigest.algorithm &&
        request.subjectKeySetDigest.value === expected.subjectKeySetDigest.value &&
        request.requiredAlgorithms.length === expected.requiredAlgorithms.length &&
        request.requiredAlgorithms.every((algorithm, index) =>
          algorithm === expected.requiredAlgorithms[index],
        ) &&
        request.consumedAt.length > 0 &&
        request.challenge.challengeId === stored.challenge.challengeId &&
        request.challenge.issuedAt === stored.challenge.issuedAt &&
        request.challenge.expiresAt === stored.challenge.expiresAt &&
        request.challenge.nonce.byteLength === stored.challenge.nonce.byteLength &&
        request.challenge.nonce.every((byte, index) =>
          byte === stored.challenge.nonce[index],
        );
      if (!sameContext) return { status: "challenge-binding-mismatch" };
      if (
        consumedAtMs < Date.parse(stored.challenge.issuedAt) ||
        consumedAtMs >= Date.parse(stored.challenge.expiresAt) ||
        Date.parse(request.provedAt) < Date.parse(stored.challenge.issuedAt) ||
        Date.parse(request.provedAt) >= Date.parse(stored.challenge.expiresAt)
      ) {
        return { status: "challenge-expired" };
      }
      if (
        stored.proofDigest?.algorithm === request.proofDigest.algorithm &&
        stored.proofDigest.value === request.proofDigest.value
      ) {
        return {
          status: "already-consumed",
          consumedAt: stored.consumedAt ?? request.consumedAt,
        };
      }
      if (stored.proofDigest !== undefined) return { status: "replay-detected" };
      stored.proofDigest = Object.freeze({
        algorithm: request.proofDigest.algorithm,
        value: request.proofDigest.value,
      });
      stored.consumedAt = request.consumedAt;
      return { status: "consumed", consumedAt: request.consumedAt };
    },
  };
}

export interface CreateSubjectEnrollmentProofInputsOptions extends Pick<IssueOptions, "signaturePolicy"> {
  readonly resolveSubjectKey: (subjectId: string, keyFingerprint: string) => MajikKey | undefined;
}

/** Build one local real-key proof for every public subject-key binding in a test draft. */
export async function createSubjectEnrollmentProofInputs(
  issuer: MajikLicenseIssuer,
  draft: MajikLicenseDraft,
  cbor: DeterministicCborCodec,
  options: CreateSubjectEnrollmentProofInputsOptions,
): Promise<readonly SubjectEnrollmentProofInputV1[]> {
  const proofs: SubjectEnrollmentProofInputV1[] = [];
  for (const subject of draft.payload.subjects) {
    for (const binding of subject.keyBindings ?? []) {
      const signingKey = options.resolveSubjectKey(subject.subjectId, binding.fingerprint);
      if (!(signingKey instanceof MajikKey)) {
        throw new Error(
          "Missing test signing key for subject " + subject.subjectId +
          " and fingerprint " + binding.fingerprint,
        );
      }
      const issueOptions: Pick<IssueOptions, "signaturePolicy"> = options.signaturePolicy
        ? { signaturePolicy: options.signaturePolicy }
        : {};
      const challenge = await issuer.createSubjectEnrollmentChallenge(draft, {
        subjectId: subject.subjectId,
        keyFingerprint: binding.fingerprint,
        ...issueOptions,
      });
      const requiredAlgorithms = issueOptions.signaturePolicy?.algorithms ??
        binding.keys.map((key) => key.algorithmId);
      const provedAt = new Date(Math.max(
        Date.now(),
        Date.parse(challenge.issuedAt),
      )).toISOString();
      const signingProvider = new MajikSignatureV2Adapter({
        signingKey,
        cbor,
      });
      const proof = await createSubjectEnrollmentProofV1({
        draft,
        challenge,
        subjectId: subject.subjectId,
        keyFingerprint: binding.fingerprint,
        requiredAlgorithms,
        provedAt,
        cbor,
        signingProvider,
        ...(issueOptions.signaturePolicy?.allowExperimental === true
          ? { allowExperimental: true }
          : {}),
      });
      proofs.push(Object.freeze({
        subjectId: subject.subjectId,
        keyFingerprint: binding.fingerprint,
        proof,
      }));
    }
  }
  return Object.freeze(proofs);
}

export async function issueWithSubjectEnrollment(
  issuer: MajikLicenseIssuer,
  draft: MajikLicenseDraft,
  cbor: DeterministicCborCodec,
  options: CreateSubjectEnrollmentProofInputsOptions,
): Promise<Awaited<ReturnType<MajikLicenseIssuer["issue"]>>> {
  const subjectEnrollmentProofs = await createSubjectEnrollmentProofInputs(
    issuer,
    draft,
    cbor,
    options,
  );
  return issuer.issue(draft, {
    ...(options.signaturePolicy ? { signaturePolicy: options.signaturePolicy } : {}),
    subjectEnrollmentProofs,
  });
}
