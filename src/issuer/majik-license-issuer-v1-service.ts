import { MajikKey } from "@majikah/majik-key";
import {
  MajikHash,
  MajikSignatureEnvelopeV2,
  type ExpectedSignerV2,
} from "@majikah/majik-signature";
import {
  MajikLicenseAuthorizationError,
  MajikLicenseConfigurationError,
  MajikLicenseCryptoError,
  MajikLicenseInputError,
  MajikLicensePolicyError,
} from "../core/errors/index.js";
import { MJKLIC_V1_CBOR_OPTIONS, type DeterministicCborCodec } from "../core/cbor/types.js";
import { toCborValue } from "../core/cbor/value.js";
import { MajikLicense } from "../core/model/majik-license.js";
import { MajikLicenseDraft } from "../core/model/majik-license-draft.js";
import type { IssueOptions } from "../core/types/options.js";
import type {
  SubjectEnrollmentChallengeIssueRequest,
  SubjectEnrollmentChallengeV1,
  SubjectEnrollmentStateProvider,
  SubjectEnrollmentProofInputV1,
} from "../core/types/subject-enrollment.js";
import { MAX_SUBJECT_ENROLLMENT_CHALLENGE_AGE_SECONDS } from "../core/types/subject-enrollment.js";
import type { LicensePayloadV1 } from "../core/types/payload.js";
import type { LicenseMetadata } from "../core/types/license-metadata.js";
import type {
  MajikLicenseFinalizationStatementV1,
  MajikSignatureEnvelopeV2Data,
  RecipientAcceptanceStatementV1,
} from "../core/types/proofs.js";
import type { SignerDescriptor, SubjectKeyBinding } from "../core/types/key.js";
import {
  assertCanonicalTimestamp,
  assertDenseArray,
  assertExactKeys,
  assertPlainRecord,
  assertString,
  cloneAndFreezeJsonObject,
} from "../core/validation/guards.js";
import type { SubjectId } from "../core/types/common.js";
import type { MajikLicenseFactory } from "../factory/majik-license-factory.js";
import { DeterministicCborV1PayloadCanonicalizer } from "../protocol/v1/canonical.js";
import {
  MJKLIC_V1_ACCEPTANCE_DOMAIN,
  MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
  MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN,
} from "../protocol/v1/canonical.js";
import {
  buildSubjectEnrollmentStatementV1,
  createSubjectEnrollmentProofV1,
  encodeSubjectEnrollmentStatementV1,
} from "../subject-enrollment/statement.js";
import { MajikSignatureV2CborWireCodec } from "../adapters/majik-signature/v2-cbor-wire-codec.js";
import type { MajikSignatureAdapter } from "../adapters/majik-signature/types.js";
import { toMajikKeyIds } from "../adapters/majik-signature/key-ids.js";
import { toMajikSignatureEnvelopeV2Data } from "../adapters/majik-signature/sdk-data.js";
import { encodeBase64Url } from "../core/utils/encoding.js";
import { equalStringSets, hasUniqueStrings } from "../core/utils/collections.js";
import { buildSignerDescriptorFromBinding, equalSignerSets, toExpectedSignerDescriptor } from "../core/utils/signers.js";
import { toLicenseDigest } from "../core/utils/digests.js";
import { stableStringify } from "../core/utils/serialization.js";
import type {
  GeneratedRecipientKeyIssueResult,
  RecipientKeyProvisioningOutput,
} from "../provisioning/types.js";
import type {
  CreateSubjectEnrollmentChallengeOptions,
  IssueWithGeneratedRecipientKeyOptions,
  MajikLicenseIssuerPort,
} from "./types.js";

const FINALIZATION_STATEMENT_VERSION = Object.freeze({
  protocolVersion: 1 as const,
  payloadSchemaVersion: 1 as const,
  containerVersion: 1 as const,
});

const sameStrings = equalStringSets;
const sameSignerSets = equalSignerSets;
const toExpectedSigner = (descriptor: SignerDescriptor): ExpectedSignerV2 =>
  toExpectedSignerDescriptor(descriptor, toMajikKeyIds);
const digestToLicenseValue = (bytes: Uint8Array) =>
  toLicenseDigest(MajikHash.digest(bytes).toJSON());

  /** Dependencies and issuer identity required by the concrete MJKLIC V1 issuance service. */
export interface MajikLicenseIssuerV1ServiceOptions {
  readonly issuerId: string;
  readonly issuerKeyId: string;
  readonly signingKey: MajikKey;
  readonly factory: MajikLicenseFactory;
  readonly cbor: DeterministicCborCodec;
  readonly signatureAdapter: MajikSignatureAdapter;
  /** Required constructor-level policy before any experimental algorithm is accepted during finalization. */
  readonly allowExperimental?: boolean;
  /** Trusted host-owned challenge state; required whenever the draft contains subject keys. */
  readonly subjectEnrollmentStateProvider?: SubjectEnrollmentStateProvider;
}

/**
 * Concrete issuer-side MJKLIC V1 lifecycle implementation.
 *
 * It signs canonical payloads, creates pending documents, merges only one newly
 * verified recipient response at a time, and revalidates the entire acceptance
 * set before sealing/finalizing. Recipient-side acceptance remains a separate
 * application/client operation.
 */
export class MajikLicenseIssuerV1Service implements MajikLicenseIssuerPort {
  readonly #issuerId: string;
  readonly #issuerKeyId: string;
  readonly #key: MajikKey;
  readonly #factory: MajikLicenseFactory;
  readonly #cbor: DeterministicCborCodec;
  readonly #signature: MajikSignatureAdapter;
  readonly #canonicalizer: DeterministicCborV1PayloadCanonicalizer;
  readonly #signatureWire: MajikSignatureV2CborWireCodec;
  readonly #allowExperimental: boolean;
  readonly #subjectEnrollmentState?: SubjectEnrollmentStateProvider;

  /** Dependencies and issuer identity required by the concrete MJKLIC V1 issuance service. */
  constructor(options: MajikLicenseIssuerV1ServiceOptions) {
    if (!options || !(options.signingKey instanceof MajikKey)) {
      throw new MajikLicenseConfigurationError(
        "MajikLicenseIssuerV1Service requires a local MajikKey signing handle",
      );
    }
    if (!options.factory || typeof options.factory.fromJSON !== "function") {
      throw new MajikLicenseConfigurationError(
        "MajikLicenseIssuerV1Service requires a MajikLicenseFactory",
      );
    }
    if (!options.cbor || typeof options.cbor.encode !== "function") {
      throw new MajikLicenseConfigurationError(
        "MajikLicenseIssuerV1Service requires the deterministic-CBOR codec",
      );
    }
    if (!options.signatureAdapter ||
        typeof options.signatureAdapter.resolveAlgorithms !== "function" ||
        typeof options.signatureAdapter.sign !== "function" ||
        typeof options.signatureAdapter.verify !== "function" ||
        typeof options.signatureAdapter.seal !== "function" ||
        typeof options.signatureAdapter.signFinalization !== "function") {
      throw new MajikLicenseConfigurationError(
        "MajikLicenseIssuerV1Service requires a complete Majik Signature adapter",
      );
    }
    if (typeof options.issuerId !== "string" || options.issuerId.length === 0 ||
        typeof options.issuerKeyId !== "string" || options.issuerKeyId.length === 0) {
      throw new MajikLicenseConfigurationError(
        "MajikLicenseIssuerV1Service requires configured issuerId and issuerKeyId values",
      );
    }

    this.#issuerId = options.issuerId;
    this.#issuerKeyId = options.issuerKeyId;
    this.#key = options.signingKey;
    this.#factory = options.factory;
    this.#cbor = options.cbor;
    this.#signature = options.signatureAdapter;
    this.#canonicalizer = new DeterministicCborV1PayloadCanonicalizer(options.cbor);
    this.#signatureWire = new MajikSignatureV2CborWireCodec();
    this.#allowExperimental = options.allowExperimental === true;
    if (options.subjectEnrollmentStateProvider !== undefined &&
        (typeof options.subjectEnrollmentStateProvider.issueChallenge !== "function" ||
          typeof options.subjectEnrollmentStateProvider.consumeChallenge !== "function")) {
      throw new MajikLicenseConfigurationError(
        "SubjectEnrollmentStateProvider must implement issueChallenge() and consumeChallenge()",
      );
    }
    this.#subjectEnrollmentState = options.subjectEnrollmentStateProvider;
    Object.freeze(this);
  }

  /** Sign and issue a validated draft, first validating any required subject key enrollment proofs. */
  async issue(draft: MajikLicenseDraft, options: IssueOptions = {}): Promise<MajikLicense> {
    if (!(draft instanceof MajikLicenseDraft)) {
      throw new MajikLicenseInputError("issue requires a MajikLicenseDraft created by the factory");
    }
    this.#assertIssuerIdentity(draft.payload);
    const algorithmIds = this.#resolveAlgorithms(options);
    const allowExperimental = options.signaturePolicy?.allowExperimental === true;
    const enrolledPayload = await this.#enrollSubjectKeyBindings(
      draft,
      options.subjectEnrollmentProofs,
      algorithmIds,
      allowExperimental,
    );
    const enrolledDraft = enrolledPayload === draft.payload
      ? draft
      : draft.withPayload(enrolledPayload);
    return this.#issueWithAlgorithms(enrolledDraft, algorithmIds, allowExperimental);
  }

  /** Issue a bounded challenge bound to the issuer, license draft, audience set, subject, and exact public key. */
  async createSubjectEnrollmentChallenge(
    draft: MajikLicenseDraft,
    options: CreateSubjectEnrollmentChallengeOptions,
  ): Promise<SubjectEnrollmentChallengeV1> {
    if (!(draft instanceof MajikLicenseDraft)) {
      throw new MajikLicenseInputError(
        "createSubjectEnrollmentChallenge requires a MajikLicenseDraft created by the factory",
      );
    }
    if (!options || typeof options.subjectId !== "string" ||
        typeof options.keyFingerprint !== "string") {
      throw new MajikLicenseInputError(
        "Subject enrollment challenge requires an authenticated subject ID and key fingerprint",
      );
    }
    assertString(options.subjectId, "subjectEnrollment.subjectId", 256);
    assertString(options.keyFingerprint, "subjectEnrollment.keyFingerprint", 256);
    this.#assertIssuerIdentity(draft.payload);
    const stateProvider = this.#subjectEnrollmentState;
    if (!stateProvider) {
      throw new MajikLicenseConfigurationError(
        "A SubjectEnrollmentStateProvider is required for key-bound issuance",
      );
    }
    if (typeof this.#signature.verifyDetached !== "function") {
      throw new MajikLicenseConfigurationError(
        "The configured signature adapter must support detached signature verification",
      );
    }
    const algorithmIds = this.#resolveAlgorithms(options);
    const subject = draft.payload.subjects.find((item) => item.subjectId === options.subjectId);
    if (!subject) {
      throw new MajikLicensePolicyError("Subject is not present in the enrollment draft");
    }
    const matches = (subject.keyBindings ?? []).filter((binding) =>
      binding.fingerprint === options.keyFingerprint,
    );
    if (matches.length !== 1) {
      throw new MajikLicensePolicyError(
        "Enrollment challenge requires exactly one matching subject key binding",
      );
    }
    const binding = matches[0];
    if (!binding) throw new MajikLicensePolicyError("Subject key binding is missing");
    if (binding.enrolledAt !== undefined || binding.enrollmentProofId !== undefined) {
      throw new MajikLicensePolicyError(
        "Draft enrollment provenance must not be supplied by the caller",
      );
    }
    this.#signerDescriptorFromBinding(binding, algorithmIds);
    const now = new Date().toISOString();
    const request = this.#createSubjectEnrollmentChallengeRequest(
      draft.payload,
      options.subjectId,
      binding,
      algorithmIds,
      now,
    );
    let challenge: unknown;
    try {
      challenge = await stateProvider.issueChallenge(request);
    } catch (error) {
      throw new MajikLicensePolicyError(
        "Unable to issue a subject enrollment challenge",
        { cause: error },
      );
    }
    return this.#validateSubjectEnrollmentChallenge(challenge, draft.payload, request);
  }

  /** Ask the host's dedicated provisioner to create a recipient key, prove possession, and issue a finalized one-subject license. */
  async issueWithGeneratedRecipientKey(
    draft: MajikLicenseDraft,
    options: IssueWithGeneratedRecipientKeyOptions,
  ): Promise<GeneratedRecipientKeyIssueResult> {
    if (!(draft instanceof MajikLicenseDraft)) {
      throw new MajikLicenseInputError(
        "issueWithGeneratedRecipientKey requires a MajikLicenseDraft created by the factory",
      );
    }
    if (!options || typeof options.subjectId !== "string" || options.subjectId.length === 0 ||
        typeof options.recipientKeyProvisioner?.generateRecipientKey !== "function") {
      throw new MajikLicenseInputError(
        "Generated-recipient-key issuance requires a subjectId and dedicated key provisioner",
      );
    }
    if (draft.payload.acceptancePolicy.mode !== "none" ||
        (draft.payload.subjectProofPolicy !== undefined &&
          draft.payload.subjectProofPolicy.mode !== "none") ||
        draft.payload.subjects.length !== 1 ||
        draft.payload.subjects[0]?.subjectId !== options.subjectId) {
      throw new MajikLicensePolicyError(
        "Generated-recipient-key issuance requires one matching subject, acceptance mode none, and subjectProofPolicy omitted or none",
      );
    }
    if (options.subjectEnrollmentProofs !== undefined) {
      assertDenseArray<unknown>(
        options.subjectEnrollmentProofs,
        "options.subjectEnrollmentProofs",
        1,
        0,
      );
      if (options.subjectEnrollmentProofs.length !== 0) {
        throw new MajikLicensePolicyError(
          "Generated-recipient-key issuance does not accept caller-supplied enrollment proofs",
        );
      }
    }

    const algorithmIds = this.#resolveAlgorithms(options);
    const generated = await options.recipientKeyProvisioner.generateRecipientKey({
      licenseId: draft.payload.licenseId,
      subjectId: options.subjectId,
      requiredAlgorithms: algorithmIds,
    });
    const material = generated?.recoveryMaterial;
    try {
      this.#assertGeneratedBinding(generated, algorithmIds);
      const subject = draft.payload.subjects[0];
      if (!subject) {
        throw new MajikLicensePolicyError("Generated-recipient-key issuance requires one matching subject");
      }
      if ((subject.keyBindings?.length ?? 0) > 0 ||
          subject.acceptanceKeyBindingFingerprint !== undefined) {
        throw new MajikLicensePolicyError(
          "Generated-recipient-key issuance requires a subject with no pre-existing key bindings",
        );
      }
      if (!generated.signingProvider ||
          typeof generated.signingProvider.signDetached !== "function") {
        throw new MajikLicenseConfigurationError(
          "Generated recipient key provider must expose a non-exporting enrollment signing capability",
        );
      }
      const updatedSubject = {
        ...subject,
        keyBindings: [generated.publicKeyBinding],
      };
      const updatedDraft = draft.withPayload({
        ...draft.payload,
        subjects: [updatedSubject],
      });
      const challenge = await this.createSubjectEnrollmentChallenge(updatedDraft, {
        subjectId: options.subjectId,
        keyFingerprint: generated.publicKeyBinding.fingerprint,
        ...(options.signaturePolicy ? { signaturePolicy: options.signaturePolicy } : {}),
      });
      const provedAt = new Date().toISOString();
      const proof = await createSubjectEnrollmentProofV1({
        draft: updatedDraft,
        challenge,
        subjectId: options.subjectId,
        keyFingerprint: generated.publicKeyBinding.fingerprint,
        requiredAlgorithms: algorithmIds,
        provedAt,
        cbor: this.#cbor,
        signingProvider: generated.signingProvider,
        allowExperimental: options.signaturePolicy?.allowExperimental === true,
      });
      const license = await this.issue(updatedDraft, {
        ...(options.signaturePolicy ? { signaturePolicy: options.signaturePolicy } : {}),
        subjectEnrollmentProofs: [{
          subjectId: options.subjectId,
          keyFingerprint: generated.publicKeyBinding.fingerprint,
          proof,
        }],
      });
      const enrolledSubject = license.payload.subjects.find((item) =>
        item.subjectId === options.subjectId,
      );
      const enrolledBindings = enrolledSubject?.keyBindings?.filter((binding) =>
        binding.fingerprint === generated.publicKeyBinding.fingerprint,
      ) ?? [];
      const enrolledBinding = enrolledBindings[0];
      if (enrolledBindings.length !== 1 || !enrolledBinding) {
        throw new MajikLicensePolicyError(
          "Issued license must contain the exactly-once enrollment-verified generated key binding",
        );
      }
      if (!license.isFinalized) {
        throw new MajikLicensePolicyError(
          "Generated-recipient-key issuance must finalize immediately under acceptance mode none",
        );
      }
      return Object.freeze({
        license,
        publicKeyBinding: enrolledBinding,
        recipientProvisioning: material,
      });
    } catch (error) {
      try {
        material?.dispose();
      } catch {
        // Preserve the issuance error; disposal is best-effort.
      }
      throw error;
    }
  }

  /** Validate the current pending envelope and merge exactly one newly verified subject acceptance record. */
  async collectAcceptance(
    currentPending: MajikLicense,
    recipientResponse: MajikLicense,
  ): Promise<MajikLicense> {
    if (!(currentPending instanceof MajikLicense) || !(recipientResponse instanceof MajikLicense)) {
      throw new MajikLicenseInputError("collectAcceptance requires two parsed MajikLicense documents");
    }
    if (currentPending.isFinalized || recipientResponse.isFinalized) {
      throw new MajikLicenseAuthorizationError(
        "Acceptance can only be collected from unsealed pending licenses",
      );
    }
    if (stableStringify(currentPending.payload) !== stableStringify(recipientResponse.payload)) {
      throw new MajikLicenseAuthorizationError(
        "Recipient response must preserve the exact issuer-signed license payload",
      );
    }

    const currentData = currentPending.document.proofs.signatureEnvelope;
    const responseData = recipientResponse.document.proofs.signatureEnvelope;
    const currentEnvelope = this.#parseEnvelope(currentData);
    const responseEnvelope = this.#parseEnvelope(responseData);
    if (currentEnvelope.isSealed || responseEnvelope.isSealed) {
      throw new MajikLicenseAuthorizationError("Cannot collect acceptance from a sealed envelope");
    }

    const currentVerified = await this.#verifyEnvelope(currentPending.payload, currentEnvelope);
    const responseVerified = await this.#verifyEnvelope(recipientResponse.payload, responseEnvelope);

    const currentBySigner = new Map(
      currentEnvelope.signatures.map((record) => [record.signerId, stableStringify(record.toJSON())]),
    );
    const newRecords = responseEnvelope.signatures.filter((record) => {
      const existing = currentBySigner.get(record.signerId);
      if (existing !== undefined) {
        if (existing !== stableStringify(record.toJSON())) {
          throw new MajikLicenseAuthorizationError(
            "Recipient response attempts to replace an existing issuer/acceptance signature",
          );
        }
        return false;
      }
      return true;
    });
    if (newRecords.length !== 1) {
      throw new MajikLicensePolicyError(
        "A recipient response must contribute exactly one new eligible acceptance signature",
        { context: { newSignatureCount: newRecords.length } },
      );
    }

    const newRecord = newRecords[0];
    if (!newRecord) {
      throw new MajikLicensePolicyError("Recipient response did not contain a new acceptance signature");
    }
    if (newRecord.signerId === this.#key.fingerprint) {
      throw new MajikLicensePolicyError("A recipient response cannot replace or add an issuer record");
    }
    const subjectId = responseVerified.signerSubjects.get(newRecord.signerId);
    if (!subjectId || currentVerified.acceptedSubjectIds.has(subjectId)) {
      throw new MajikLicensePolicyError(
        "The newly supplied acceptance record is not from a distinct, previously unaccepted subject",
      );
    }

    const mergedEnvelope = currentEnvelope.withSignature(newRecord);
    return this.#factory.fromJSON({
      ...currentPending.document,
      proofs: {
        ...currentPending.document.proofs,
        signatureEnvelope: toMajikSignatureEnvelopeV2Data(mergedEnvelope.toJSON()),
      },
    });
  }

  /** Revalidate the issuer and all acceptance records, seal the envelope, and sign its finalization attestation. */
  async finalize(pending: MajikLicense): Promise<MajikLicense> {
    if (!(pending instanceof MajikLicense)) {
      throw new MajikLicenseInputError("finalize requires a parsed MajikLicense document");
    }
    if (pending.isFinalized) {
      throw new MajikLicenseAuthorizationError("License is already finalized");
    }
    return this.#finalizePending(
      pending.payload,
      this.#parseEnvelope(pending.document.proofs.signatureEnvelope),
      pending.metadata,
    );
  }

  #resolveAlgorithms(options: IssueOptions): readonly string[] {
    const allowExperimental = options.signaturePolicy?.allowExperimental === true;
    if (allowExperimental && !this.#allowExperimental) {
      throw new MajikLicensePolicyError(
        "This issuer service is not configured to permit experimental signature algorithms",
      );
    }
    const resolved = this.#signature.resolveAlgorithms({
      requested: options.signaturePolicy?.algorithms,
      allowExperimental,
    });
    const algorithms = Array.from(resolved.algorithmIds);
    if (algorithms.length === 0 || !hasUniqueStrings(algorithms)) {
      throw new MajikLicensePolicyError("Issuer signature algorithm selection must be non-empty and unique");
    }
    if (!this.#key.hasKeys(toMajikKeyIds(algorithms))) {
      throw new MajikLicensePolicyError(
        "Issuer MajikKey is missing one or more selected signature keypairs",
        { context: { requiredAlgorithms: algorithms.join(",") } },
      );
    }
    return Object.freeze(algorithms);
  }

  #createSubjectEnrollmentChallengeRequest(
    payload: LicensePayloadV1,
    subjectId: string,
    binding: SubjectKeyBinding,
    algorithmIds: readonly string[],
    now: string,
  ): SubjectEnrollmentChallengeIssueRequest {
    const descriptor = this.#signerDescriptorFromBinding(binding, algorithmIds);
    const keySetBytes = this.#cbor.encode(
      toCborValue(
        [...descriptor.keys].sort((left, right) =>
          left.algorithmId < right.algorithmId ? -1 :
            left.algorithmId > right.algorithmId ? 1 : 0,
        ),
        "subjectEnrollment.keySet",
      ),
      MJKLIC_V1_CBOR_OPTIONS,
    );
    if (!(keySetBytes instanceof Uint8Array) || keySetBytes.byteLength === 0) {
      throw new MajikLicenseInputError("Subject enrollment key set did not encode to canonical CBOR bytes");
    }
    return Object.freeze({
      issuerId: payload.issuer.issuerId,
      issuerKeyId: payload.issuer.keyId,
      licenseId: payload.licenseId,
      audiences: Object.freeze([...payload.audience].sort()),
      subjectId,
      subjectKeyFingerprint: binding.fingerprint,
      subjectKeySetDigest: digestToLicenseValue(keySetBytes),
      requiredAlgorithms: Object.freeze([...algorithmIds].sort()),
      now,
    });
  }

  #validateSubjectEnrollmentChallenge(
    value: unknown,
    payload: LicensePayloadV1,
    request: SubjectEnrollmentChallengeIssueRequest,
  ): SubjectEnrollmentChallengeV1 {
    const record = assertPlainRecord(value, "subjectEnrollmentChallenge");
    assertExactKeys(
      record,
      ["challengeId", "nonce", "issuedAt", "expiresAt"],
      "subjectEnrollmentChallenge",
    );
    assertString(record.challengeId, "subjectEnrollmentChallenge.challengeId", 256);
    if (!(record.nonce instanceof Uint8Array) || record.nonce.byteLength !== 32) {
      throw new MajikLicensePolicyError(
        "Subject enrollment challenge nonce must contain exactly 32 bytes",
      );
    }
    assertCanonicalTimestamp(record.issuedAt, "subjectEnrollmentChallenge.issuedAt");
    assertCanonicalTimestamp(record.expiresAt, "subjectEnrollmentChallenge.expiresAt");
    const issuedAt = Date.parse(record.issuedAt);
    const expiresAt = Date.parse(record.expiresAt);
    const notBefore = payload.validity.notBefore ?? payload.validity.issuedAt;
    if (
      record.issuedAt !== request.now ||
      expiresAt <= issuedAt ||
      expiresAt - issuedAt > MAX_SUBJECT_ENROLLMENT_CHALLENGE_AGE_SECONDS * 1_000 ||
      issuedAt < Date.parse(payload.validity.issuedAt) ||
      issuedAt < Date.parse(notBefore) ||
      (payload.validity.expiresAt !== undefined &&
        expiresAt > Date.parse(payload.validity.expiresAt)) ||
      Date.parse(request.now) >= expiresAt
    ) {
      throw new MajikLicensePolicyError(
        "Subject enrollment challenge has an invalid lifetime or license binding",
      );
    }
    return Object.freeze({
      challengeId: record.challengeId,
      nonce: Uint8Array.from(record.nonce),
      issuedAt: record.issuedAt,
      expiresAt: record.expiresAt,
    });
  }

  async #enrollSubjectKeyBindings(
    draft: MajikLicenseDraft,
    suppliedProofs: readonly SubjectEnrollmentProofInputV1[] | undefined,
    algorithmIds: readonly string[],
    allowExperimental: boolean,
  ): Promise<LicensePayloadV1> {
    const payload = draft.payload;
    const expected: Array<{ readonly subjectId: string; readonly binding: SubjectKeyBinding }> = [];
    for (const subject of payload.subjects) {
      for (const binding of subject.keyBindings ?? []) {
        expected.push({ subjectId: subject.subjectId, binding });
      }
    }
    if (expected.length === 0) {
      if (suppliedProofs !== undefined) {
        assertDenseArray<SubjectEnrollmentProofInputV1>(suppliedProofs, "subjectEnrollmentProofs", 256, 0);
        if (suppliedProofs.length !== 0) {
          throw new MajikLicensePolicyError(
            "Subject enrollment proofs were supplied for a draft without subject key bindings",
          );
        }
      }
      return payload;
    }
    const stateProvider = this.#subjectEnrollmentState;
    if (!stateProvider) {
      throw new MajikLicenseConfigurationError(
        "A SubjectEnrollmentStateProvider is required before issuing a license with subject key bindings",
      );
    }
    if (typeof this.#signature.verifyDetached !== "function") {
      throw new MajikLicenseConfigurationError(
        "The configured signature adapter must support detached signature verification for enrollment",
      );
    }
    if (suppliedProofs === undefined) {
      throw new MajikLicensePolicyError(
        "Every subject key binding requires a verified enrollment proof before issuance",
      );
    }
    assertDenseArray<SubjectEnrollmentProofInputV1>(suppliedProofs, "subjectEnrollmentProofs", 256, 0);
    if (suppliedProofs.length !== expected.length) {
      throw new MajikLicensePolicyError(
        "Exactly one subject enrollment proof is required for every subject key binding",
      );
    }

    const proofByBinding = new Map<string, { readonly proof: Record<string, unknown> }>();
    for (let index = 0; index < suppliedProofs.length; index += 1) {
      const input = assertPlainRecord(suppliedProofs[index], `subjectEnrollmentProofs[${index}]`);
      assertExactKeys(
        input,
        ["subjectId", "keyFingerprint", "proof"],
        `subjectEnrollmentProofs[${index}]`,
      );
      assertString(input.subjectId, `subjectEnrollmentProofs[${index}].subjectId`, 256);
      assertString(input.keyFingerprint, `subjectEnrollmentProofs[${index}].keyFingerprint`, 256);
      const key = JSON.stringify([input.subjectId, input.keyFingerprint]);
      if (proofByBinding.has(key)) {
        throw new MajikLicensePolicyError("Duplicate subject enrollment proof for a key binding");
      }
      proofByBinding.set(key, {
        proof: assertPlainRecord(input.proof, `subjectEnrollmentProofs[${index}].proof`),
      });
    }

    const expectedKeys = new Set(expected.map((entry) =>
      JSON.stringify([entry.subjectId, entry.binding.fingerprint]),
    ));
    if (proofByBinding.size !== expectedKeys.size ||
        [...proofByBinding.keys()].some((key) => !expectedKeys.has(key))) {
      throw new MajikLicensePolicyError(
        "Enrollment proofs must match every and only the subject key bindings in the draft",
      );
    }

    const enrollmentBySubject = new Map<
      string,
      Map<string, { readonly challengeId: string; readonly enrolledAt: string }>
    >();
    const challengeIds = new Set<string>();
    for (const entry of expected) {
      const { subjectId, binding } = entry;
      if (binding.enrolledAt !== undefined || binding.enrollmentProofId !== undefined) {
        throw new MajikLicensePolicyError(
          "Caller-supplied enrollment provenance cannot establish subject key possession",
        );
      }
      const expectedSigner = this.#signerDescriptorFromBinding(binding, algorithmIds);
      const input = proofByBinding.get(JSON.stringify([subjectId, binding.fingerprint]));
      if (!input) throw new MajikLicensePolicyError("Subject enrollment proof is missing");
      const proof = input.proof;
      assertExactKeys(proof, ["challenge", "provedAt", "signature"], "subjectEnrollmentProof");
      const provedAt = proof.provedAt;
      assertCanonicalTimestamp(provedAt, "subjectEnrollmentProof.provedAt");
      const challengeRecord = assertPlainRecord(
        proof.challenge,
        "subjectEnrollmentProof.challenge",
      );
      const issuedAt = challengeRecord.issuedAt;
      assertString(
        issuedAt,
        "subjectEnrollmentProof.challenge.issuedAt",
        64,
      );
      if (typeof issuedAt !== "string") {
        throw new MajikLicenseInputError("Subject enrollment challenge issuedAt is malformed");
      }
      const request = this.#createSubjectEnrollmentChallengeRequest(
        payload,
        subjectId,
        binding,
        algorithmIds,
        issuedAt,
      );
      const challenge = this.#validateSubjectEnrollmentChallenge(
        challengeRecord,
        payload,
        request,
      );
      const verificationNow = new Date().toISOString();
      if (Date.parse(verificationNow) >= Date.parse(challenge.expiresAt)) {
        throw new MajikLicensePolicyError("Subject enrollment challenge has expired");
      }
      if (Date.parse(provedAt) > Date.parse(verificationNow)) {
        throw new MajikLicensePolicyError("Subject enrollment proof timestamp must not be in the future");
      }
      if (challengeIds.has(challenge.challengeId)) {
        throw new MajikLicensePolicyError("Each subject key binding requires a distinct enrollment challenge");
      }
      challengeIds.add(challenge.challengeId);

      const statement = buildSubjectEnrollmentStatementV1({
        draft,
        challenge,
        subjectId,
        keyFingerprint: binding.fingerprint,
        requiredAlgorithms: algorithmIds,
        provedAt,
        cbor: this.#cbor,
      });
      const statementBytes = encodeSubjectEnrollmentStatementV1(statement, this.#cbor);
      const signature = cloneAndFreezeJsonObject(
        proof.signature,
        16,
        "subjectEnrollmentProof.signature",
      );
      const verified = await this.#signature.verifyDetached({
        record: signature,
        payload: statementBytes,
        domain: MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN,
        requiredAlgorithms: [...algorithmIds].sort(),
        expectedSigner,
        allowExperimental,
        expectedTimestamp: provedAt,
        expectedValidUntil: challenge.expiresAt,
        now: verificationNow,
      });
      if (!verified) {
        throw new MajikLicenseAuthorizationError(
          "Subject enrollment detached signature verification failed",
        );
      }

      const signatureBytes = this.#cbor.encode(
        toCborValue(signature, "subjectEnrollmentProof.signature"),
        MJKLIC_V1_CBOR_OPTIONS,
      );
      if (!(signatureBytes instanceof Uint8Array) || signatureBytes.byteLength === 0) {
        throw new MajikLicenseInputError("Subject enrollment signature did not encode to canonical CBOR");
      }
      const proofDigest = digestToLicenseValue(signatureBytes);
      const consumedAt = new Date().toISOString();
      if (Date.parse(consumedAt) >= Date.parse(challenge.expiresAt)) {
        throw new MajikLicensePolicyError(
          "Subject enrollment challenge expired before atomic proof consumption",
        );
      }
      let consumed: Awaited<ReturnType<SubjectEnrollmentStateProvider["consumeChallenge"]>>;
      try {
        const challengeContext = {
          issuerId: request.issuerId,
          issuerKeyId: request.issuerKeyId,
          licenseId: request.licenseId,
          audiences: request.audiences,
          subjectId: request.subjectId,
          subjectKeyFingerprint: request.subjectKeyFingerprint,
          subjectKeySetDigest: request.subjectKeySetDigest,
          requiredAlgorithms: request.requiredAlgorithms,
        };
        consumed = await stateProvider.consumeChallenge({
          ...challengeContext,
          challenge,
          provedAt,
          consumedAt,
          proofDigest,
        });
      } catch (error) {
        throw new MajikLicensePolicyError(
          "Unable to consume subject enrollment challenge state",
          { cause: error },
        );
      }
      const consumptionResult = assertPlainRecord(
        consumed,
        "subjectEnrollmentStateProvider.consumeChallenge result",
      );
      assertString(
        consumptionResult.status,
        "subjectEnrollmentStateProvider.consumeChallenge result.status",
        64,
      );
      if (consumptionResult.status !== "consumed" &&
          consumptionResult.status !== "already-consumed") {
        assertExactKeys(
          consumptionResult,
          ["status"],
          "subjectEnrollmentStateProvider.consumeChallenge result",
        );
        throw new MajikLicensePolicyError(
          "Subject enrollment challenge was not accepted: " + consumptionResult.status,
        );
      }
      assertExactKeys(
        consumptionResult,
        ["status", "consumedAt"],
        "subjectEnrollmentStateProvider.consumeChallenge result",
      );
      const authoritativeConsumedAt = consumptionResult.consumedAt;
      assertCanonicalTimestamp(
        authoritativeConsumedAt,
        "subjectEnrollmentStateProvider.consumeChallenge result.consumedAt",
      );
      if (Date.parse(authoritativeConsumedAt) < Date.parse(challenge.issuedAt) ||
          Date.parse(authoritativeConsumedAt) >= Date.parse(challenge.expiresAt)) {
        throw new MajikLicensePolicyError(
          "Subject enrollment state provider returned a consumption time outside the challenge window",
        );
      }
      let byFingerprint = enrollmentBySubject.get(subjectId);
      if (!byFingerprint) {
        byFingerprint = new Map<
          string,
          { readonly challengeId: string; readonly enrolledAt: string }
        >();
        enrollmentBySubject.set(subjectId, byFingerprint);
      }
      byFingerprint.set(binding.fingerprint, {
        challengeId: challenge.challengeId,
        enrolledAt: authoritativeConsumedAt,
      });
    }

    const subjects = payload.subjects.map((subject) => {
      if (!subject.keyBindings || subject.keyBindings.length === 0) return subject;
      const enrollment = enrollmentBySubject.get(subject.subjectId);
      if (!enrollment) {
        throw new MajikLicensePolicyError("Not every subject key binding received enrollment provenance");
      }
      return {
        ...subject,
        keyBindings: subject.keyBindings.map((binding) => {
          const proofRecord = enrollment.get(binding.fingerprint);
          if (!proofRecord) {
            throw new MajikLicensePolicyError("Subject key binding is missing verified enrollment provenance");
          }
          return Object.freeze({
            ...binding,
            enrolledAt: proofRecord.enrolledAt,
            enrollmentProofId: proofRecord.challengeId,
          });
        }),
      };
    });
    return { ...payload, subjects };
  }

  async #issueWithAlgorithms(
    draft: MajikLicenseDraft,
    algorithmIds: readonly string[],
    allowExperimental: boolean,
  ): Promise<MajikLicense> {
    const payload = draft.payload;
    this.#assertIssuerIdentity(payload);
    if (this.#key.isLocked) {
      throw new MajikLicenseCryptoError("Issuer MajikKey is locked; unlock it before issuing");
    }
    const now = new Date().toISOString();
    if (payload.validity.expiresAt !== undefined &&
        Date.parse(payload.validity.expiresAt) <= Date.parse(now)) {
      throw new MajikLicensePolicyError("Cannot issue a license whose expiry is already in the past");
    }

    const canonicalPayload = this.#canonicalizer.encode(payload);
    const signerAllowlist = this.#createSignerAllowlist(payload, algorithmIds);
    const envelope = await this.#signature.sign({
      payload: canonicalPayload,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms: algorithmIds,
      signerAllowlist,
      timestamp: payload.validity.issuedAt,
      ...(payload.validity.expiresAt !== undefined
        ? { validUntil: payload.validity.expiresAt }
        : {}),
      allowExperimental,
    });

    const pending = this.#factory.fromJSON({
      format: "MJKLIC",
      protocolVersion: 1,
      containerVersion: 1,
      payload,
      proofs: { signatureEnvelope: envelope },
      ...(draft.metadata !== undefined ? { metadata: draft.metadata } : {}),
    });
    if (payload.acceptancePolicy.mode === "none") {
      return this.#finalizePending(
        payload,
        this.#parseEnvelope(pending.document.proofs.signatureEnvelope),
        draft.metadata,
      );
    }
    return pending;
  }

  #assertIssuerIdentity(payload: LicensePayloadV1): void {
    if (payload.issuer.issuerId !== this.#issuerId ||
        payload.issuer.keyId !== this.#issuerKeyId ||
        payload.issuer.signerId !== this.#key.fingerprint) {
      throw new MajikLicenseAuthorizationError(
        "Draft issuer identity/key descriptor does not match this issuer service's configured identity",
      );
    }
  }

  #createSignerAllowlist(
    payload: LicensePayloadV1,
    algorithmIds: readonly string[],
  ): readonly SignerDescriptor[] {
    const issuerDescriptor = this.#signerDescriptorFromKey(this.#key, algorithmIds);
    const descriptors: SignerDescriptor[] = [issuerDescriptor];
    if (payload.acceptancePolicy.mode !== "none") {
      for (const subject of payload.subjects) {
        const fingerprint = subject.acceptanceKeyBindingFingerprint;
        if (!fingerprint) {
          throw new MajikLicensePolicyError(
            `Subject ${subject.subjectId} has no designated acceptance-key binding`,
          );
        }
        const binding = subject.keyBindings?.find((candidate) =>
          candidate.fingerprint === fingerprint,
        );
        if (!binding) {
          throw new MajikLicensePolicyError(
            `Subject ${subject.subjectId} acceptance-key binding is missing`,
          );
        }
        descriptors.push(this.#signerDescriptorFromBinding(binding, algorithmIds));
      }
    }
    if (!hasUniqueStrings(descriptors.map((item) => item.signerId))) {
      throw new MajikLicensePolicyError(
        "Issuer and recipient acceptance signer fingerprints must be unique",
      );
    }
    return Object.freeze(descriptors);
  }

  #signerDescriptorFromKey(
    key: MajikKey,
    algorithmIds: readonly string[],
  ): SignerDescriptor {
    const keyIds = toMajikKeyIds(algorithmIds);
    if (!key.hasKeys(keyIds)) {
      throw new MajikLicensePolicyError(
        "MajikKey is missing one or more required signer keypairs",
      );
    }
    return Object.freeze({
      signerId: key.fingerprint,
      keys: Object.freeze(keyIds.map((keyId) => Object.freeze({
        keyId,
        algorithmId: keyId,
        encoding: "base64url" as const,
        publicKey: encodeBase64Url(key.getPublicKey(keyId)),
      }))),
    });
  }

  #signerDescriptorFromBinding(
    binding: SubjectKeyBinding,
    algorithmIds: readonly string[],
  ): SignerDescriptor {
    const result = buildSignerDescriptorFromBinding(binding, algorithmIds);
    if (result.success) return result.descriptor;
    if (result.reason === "invalid-public-key") throw result.cause;
    throw new MajikLicensePolicyError(
      "Subject acceptance-key binding must contain exactly the issuer-selected public-key algorithm set",
      { context: { fingerprint: binding.fingerprint, requiredAlgorithms: algorithmIds.join(",") } },
    );
  }

  #parseEnvelope(input: MajikSignatureEnvelopeV2Data): MajikSignatureEnvelopeV2 {
    try {
      return MajikSignatureEnvelopeV2.fromJSON(input);
    } catch (error) {
      throw new MajikLicenseInputError("Invalid Majik Signature V2 envelope in issuer lifecycle operation", {
        cause: error,
      });
    }
  }

  async #verifyEnvelope(
    payload: LicensePayloadV1,
    envelope: MajikSignatureEnvelopeV2,
  ): Promise<{
    readonly algorithmIds: readonly string[];
    readonly acceptedSubjectIds: ReadonlySet<string>;
    readonly signerSubjects: ReadonlyMap<string, string>;
  }> {
    this.#assertIssuerIdentity(payload);
    if (envelope.isSealed) {
      throw new MajikLicenseAuthorizationError("Pending issuer operation requires an unsealed V2 envelope");
    }
    const policy = envelope.policy;
    if (!policy || policy.version !== 1 ||
        policy.signers.mode !== "allowlist" ||
        policy.algorithms.mode !== "issuer" ||
        policy.issuerSignerId !== this.#key.fingerprint) {
      throw new MajikLicensePolicyError(
        "MJKLIC pending envelope must carry this issuer's V2 allowlist/issuer-algorithm policy",
      );
    }
    if (!envelope.verifyPolicyIntegrity().valid) {
      throw new MajikLicenseAuthorizationError("V2 envelope policy integrity check failed");
    }

    const issuerRecord = envelope.signatures.find((record) =>
      record.signerId === this.#key.fingerprint,
    );
    if (!issuerRecord) {
      throw new MajikLicenseAuthorizationError("Pending envelope is missing the mandatory issuer signature");
    }
    const algorithms = Array.from(issuerRecord.algorithms);
    const resolved = this.#signature.resolveAlgorithms({
      requested: algorithms,
      allowExperimental: this.#allowExperimental,
    });
    if (algorithms.length !== resolved.algorithmIds.length ||
        !sameStrings(algorithms, resolved.algorithmIds)) {
      throw new MajikLicensePolicyError("Issuer record algorithm set is not canonical or supported");
    }
    const requiredAlgorithms = Array.from(resolved.algorithmIds);
    if (issuerRecord.toJSON().validUntil !== payload.validity.expiresAt) {
      throw new MajikLicensePolicyError(
        "Issuer signature validUntil must exactly match payload validity.expiresAt",
      );
    }

    const expectedDescriptors = this.#createSignerAllowlist(payload, requiredAlgorithms)
      .map(toExpectedSigner);
    if (!sameSignerSets(policy.signers.allowedSigners, expectedDescriptors)) {
      throw new MajikLicensePolicyError(
        "V2 signer allowlist must contain exactly the issuer and designated acceptance-key descriptors",
      );
    }

    const canonicalPayload = this.#canonicalizer.encode(payload);
    const now = new Date().toISOString();
    const issuerValid = await this.#signature.verify({
      envelope: toMajikSignatureEnvelopeV2Data(envelope.toJSON()),
      payload: canonicalPayload,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms,
      expectedSigner: this.#signerDescriptorFromKey(this.#key, requiredAlgorithms),
      allowExperimental: this.#allowExperimental,
      expectedTimestamp: payload.validity.issuedAt,
      now,
    });
    if (!issuerValid) {
      throw new MajikLicenseAuthorizationError("Issuer license-payload signature verification failed");
    }

    const acceptedSubjectIds = new Set<string>();
    const signerSubjects = new Map<string, string>();
    for (const subject of payload.subjects) {
      const fingerprint = subject.acceptanceKeyBindingFingerprint;
      if (fingerprint) signerSubjects.set(fingerprint, subject.subjectId);
    }

    for (const record of envelope.signatures) {
      if (record.signerId === this.#key.fingerprint) continue;
      const subjectId = signerSubjects.get(record.signerId);
      if (!subjectId || acceptedSubjectIds.has(subjectId)) {
        throw new MajikLicensePolicyError(
          "Envelope contains an unexpected or duplicate recipient acceptance signer",
        );
      }
      const subject = payload.subjects.find((item) => item.subjectId === subjectId);
      if (!subject) {
        throw new MajikLicensePolicyError("Recipient acceptance signer is not bound to a license subject");
      }
      const binding = subject.keyBindings?.find((item) =>
        item.fingerprint === subject.acceptanceKeyBindingFingerprint,
      );
      if (!binding) {
        throw new MajikLicensePolicyError("Recipient acceptance binding is missing from the issuer-signed payload");
      }
      const descriptor = this.#signerDescriptorFromBinding(binding, requiredAlgorithms);
      const recordJson = record.toJSON();
      if (typeof recordJson.timestamp !== "string") {
        throw new MajikLicenseInputError("Recipient acceptance record timestamp is missing");
      }
      const acceptedAt = recordJson.timestamp;
      const statement = this.#createAcceptanceStatement(
        payload,
        subjectId,
        binding.fingerprint,
        requiredAlgorithms,
        acceptedAt,
        canonicalPayload,
      );
      const statementBytes = this.#cbor.encode(
        toCborValue(statement, "recipientAcceptanceStatement"),
        MJKLIC_V1_CBOR_OPTIONS,
      );
      const valid = await this.#signature.verify({
        envelope: toMajikSignatureEnvelopeV2Data(envelope.toJSON()),
        payload: statementBytes,
        domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
        requiredAlgorithms,
        expectedSigner: descriptor,
        allowExperimental: this.#allowExperimental,
        expectedTimestamp: acceptedAt,
        now,
      });
      if (!valid) {
        throw new MajikLicenseAuthorizationError(
          `Recipient acceptance signature verification failed for subject ${subjectId}`,
        );
      }
      acceptedSubjectIds.add(subjectId);
    }

    if (envelope.signatures.length !== acceptedSubjectIds.size + 1) {
      throw new MajikLicensePolicyError("Envelope contains an unexpected number of signer records");
    }
    return Object.freeze({
      algorithmIds: Object.freeze(requiredAlgorithms),
      acceptedSubjectIds,
      signerSubjects,
    });
  }

  #createAcceptanceStatement(
    payload: LicensePayloadV1,
    subjectId: SubjectId,
    fingerprint: string,
    algorithms: readonly string[],
    acceptedAt: string,
    canonicalPayload: Uint8Array,
  ): RecipientAcceptanceStatementV1 {
    const statement: RecipientAcceptanceStatementV1 = {
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 1,
      purpose: "accept-license",
      licenseId: payload.licenseId,
      issuerId: payload.issuer.issuerId,
      issuerKeyId: payload.issuer.keyId,
      payloadDigest: digestToLicenseValue(canonicalPayload),
      audience: Object.freeze([...payload.audience]),
      subjectId,
      subjectKeyFingerprint: fingerprint,
      requiredAlgorithms: Object.freeze([...algorithms]),
      acceptedAt,
    };
    return Object.freeze(statement);
  }

  async #finalizePending(
    payload: LicensePayloadV1,
    envelope: MajikSignatureEnvelopeV2,
    metadata?: LicenseMetadata,
  ): Promise<MajikLicense> {
    const verified = await this.#verifyEnvelope(payload, envelope);
    const acceptedCount = verified.acceptedSubjectIds.size;
    const policy = payload.acceptancePolicy;
    if (policy.mode === "all" && acceptedCount !== payload.subjects.length) {
      throw new MajikLicensePolicyError(
        "Cannot finalize: every designated subject must accept the license",
        { context: { acceptedCount, requiredCount: payload.subjects.length } },
      );
    }
    if (policy.mode === "threshold" && acceptedCount < policy.threshold) {
      throw new MajikLicensePolicyError(
        "Cannot finalize: recipient acceptance threshold has not been reached",
        { context: { acceptedCount, threshold: policy.threshold } },
      );
    }
    if (policy.mode === "none" && acceptedCount !== 0) {
      throw new MajikLicensePolicyError(
        "Acceptance mode none must not contain recipient acceptance records",
      );
    }

    const sealed = await this.#signature.seal(
      toMajikSignatureEnvelopeV2Data(envelope.toJSON()),
      this.#key.fingerprint,
    );
    const envelopeBytes = this.#cbor.encode(
      this.#signatureWire.envelopeToWire(sealed.envelope),
      MJKLIC_V1_CBOR_OPTIONS,
    );
    const canonicalPayload = this.#canonicalizer.encode(payload);
    const finalizedAt = new Date().toISOString();
    const statement: MajikLicenseFinalizationStatementV1 = Object.freeze({
      ...FINALIZATION_STATEMENT_VERSION,
      licenseId: payload.licenseId,
      issuerId: payload.issuer.issuerId,
      payloadDigest: digestToLicenseValue(canonicalPayload),
      sealedEnvelopeDigest: digestToLicenseValue(envelopeBytes),
      // Majik Signature V2 envelope seals default to SHA3-512.
      sealHash: Object.freeze({ algorithm: "sha3-512", value: sealed.sealHash }),
      sealTimestamp: sealed.sealTimestamp,
      sealedBy: sealed.sealedBy,
      requiredAlgorithms: Object.freeze([...verified.algorithmIds]),
      finalizedAt,
    });
    const issuerSignature = await this.#signature.signFinalization(
      statement,
      verified.algorithmIds,
      payload.validity.expiresAt,
      this.#allowExperimental,
    );

    return this.#factory.fromJSON({
      format: "MJKLIC",
      protocolVersion: 1,
      containerVersion: 1,
      payload,
      proofs: {
        signatureEnvelope: sealed.envelope,
        finalizationAttestation: {
          statement,
          issuerSignature,
        },
      },
      ...(metadata !== undefined ? { metadata } : {}),
    });
  }

  #assertGeneratedBinding(
    output: RecipientKeyProvisioningOutput,
    algorithms: readonly string[],
  ): void {
    if (!output || !output.publicKeyBinding || !output.recoveryMaterial) {
      throw new MajikLicenseConfigurationError(
        "Recipient key provisioner must return a public binding and one-time recovery handle",
      );
    }
    const material = output.recoveryMaterial;
    if (typeof material.keyFingerprint !== "string" || material.keyFingerprint.length === 0 ||
        typeof material.takeRecoveryMaterial !== "function" ||
        typeof material.dispose !== "function" ||
        material.keyFingerprint !== output.publicKeyBinding.fingerprint) {
      throw new MajikLicenseConfigurationError(
        "Recipient recovery handle and public key binding must expose matching identities",
      );
    }
    this.#signerDescriptorFromBinding(output.publicKeyBinding, algorithms);
  }
}
