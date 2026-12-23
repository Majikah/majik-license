import {
  MajikLicenseConfigurationError,
  MajikLicenseError,
  MajikLicenseInputError,
} from "../core/errors/index.js";
import type { ActivationReceiptV1, ActivationReceiptStatementV1 } from "../core/types/activation.js";
import type { LicenseDigest } from "../core/types/proofs.js";
import type { SignerDescriptor, SubjectKeyBinding } from "../core/types/key.js";
import type { DeterministicCborCodec } from "../core/cbor/types.js";
import { DEFAULT_LICENSE_LIMITS } from "../core/limits.js";
import {
  assertCanonicalTimestamp as assertCanonicalTimestampGuard,
  assertDenseArray,
  assertExactKeys,
  assertNoUndefinedFields as assertNoUndefinedFieldsGuard,
  assertPlainRecord,
  assertString,
  cloneAndFreezeJsonObject,
  requireCanonicalTimestamp,
  requireString,
} from "../core/validation/guards.js";
import { equalLicenseDigests } from "../core/utils/digests.js";
import { equalStringSets, hasUniqueStrings } from "../core/utils/collections.js";
import { stableStringify } from "../core/utils/serialization.js";
import { buildSignerDescriptorFromBinding, buildSignerDescriptorFromTrustedKey } from "../core/utils/signers.js";
import { computeActivationRecipientKeyBindingDigestV1 } from "./enrollment.js";
import type { MajikSignatureAdapter, ResolvedSignatureAlgorithms } from "../adapters/majik-signature/types.js";
import {
  encodeActivationReceiptStatementV1,
} from "../protocol/v1/activation-receipt.js";
import { MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN } from "../protocol/v1/canonical.js";
import type {
  ActivationAuthorityTrustProvider,
  ActivationStateProvider,
  ActivationStateConsumptionResult,
  ActivationReceiptVerificationContext,
  ActivationReceiptVerificationResult,
  ActivationReceiptVerifier,
  TrustedActivationAuthority,
} from "./types.js";

const RECEIPT_KEYS = Object.freeze(["format", "version", "statement", "authoritySignature"]);
const STATEMENT_KEYS = Object.freeze([
  "protocolVersion",
  "payloadSchemaVersion",
  "containerVersion",
  "purpose",
  "licenseId",
  "finalizedLicenseDigest",
  "issuerId",
  "activationAuthority",
  "subjectId",
  "recipientKeyBinding",
  "recipientKeyFingerprint",
  "requiredAlgorithms",
  "deviceKeyFingerprint",
  "activationId",
  "challengeId",
  "activatedAt",
  "expiresAt",
  "seatReference",
  "activationScope",
]);
const AUTHORITY_KEYS = Object.freeze(["authorityId", "keyId"]);
const DIGEST_KEYS = Object.freeze(["algorithm", "value"]);
const BINDING_KEYS = Object.freeze(["fingerprint", "keys", "enrolledAt", "enrollmentProofId"]);
const PUBLIC_KEY_KEYS = Object.freeze(["keyId", "algorithmId", "encoding", "publicKey"]);

const sameDigest = equalLicenseDigests;
const sameStrings = (
  left: readonly string[],
  right: readonly string[],
): boolean => equalStringSets(left, right, { rejectDuplicates: true });

function stableBinding(binding: SubjectKeyBinding): string {
  const keys = [...binding.keys]
    .map((key) => ({
      keyId: key.keyId,
      algorithmId: key.algorithmId,
      encoding: key.encoding,
      publicKey: key.publicKey,
    }))
    .sort((left, right) =>
      left.algorithmId < right.algorithmId ? -1 :
        left.algorithmId > right.algorithmId ? 1 : 0,
    );
  return stableStringify({
    fingerprint: binding.fingerprint,
    keys,
    ...(binding.enrolledAt !== undefined ? { enrolledAt: binding.enrolledAt } : {}),
    ...(binding.enrollmentProofId !== undefined ? { enrollmentProofId: binding.enrollmentProofId } : {}),
  });
}

function trustedSignerDescriptor(
  trusted: TrustedActivationAuthority,
  algorithms: readonly string[],
): SignerDescriptor {
  const result = buildSignerDescriptorFromTrustedKey(trusted, algorithms, {
    maximumPublicKeyLength: 8192,
    publicKeyField: "activationAuthority.publicKey",
  });
  if (result.success) return result.descriptor;
  if (result.reason === "invalid-public-key") throw result.cause;
  if (result.reason === "algorithm-key-not-unique" || result.reason === "missing-key-list") {
    throw new Error("Activation authority key set is incomplete or ambiguous");
  }
  throw new Error("Activation authority public-key descriptor is not canonical");
}

function assertNoUndefinedFields(record: Record<string, unknown>, field: string): void {
  try {
    assertNoUndefinedFieldsGuard(record, field);
  } catch (error) {
    throw new Error(error instanceof Error ? error.message : `${field} contains undefined fields`);
  }
}

function validateBinding(value: unknown): SubjectKeyBinding {
  const binding = assertPlainRecord(value, "activationReceipt.statement.recipientKeyBinding");
  assertExactKeys(binding, BINDING_KEYS, "activationReceipt.statement.recipientKeyBinding");
  assertNoUndefinedFields(binding, "activationReceipt.statement.recipientKeyBinding");
  const fingerprint = requireString(binding.fingerprint, "recipientKeyBinding.fingerprint", 256);
  assertDenseArray<unknown>(binding.keys, "recipientKeyBinding.keys", 32, 1);
  const keys = binding.keys.map((value, index) => {
    const field = `recipientKeyBinding.keys[${index}]`;
    const key = assertPlainRecord(value, field);
    assertExactKeys(key, PUBLIC_KEY_KEYS, field);
    assertNoUndefinedFields(key, field);
    const keyId = requireString(key.keyId, `${field}.keyId`, 256);
    const algorithmId = requireString(key.algorithmId, `${field}.algorithmId`, 128);
    const publicKey = requireString(key.publicKey, `${field}.publicKey`, 8192);
    if (
      key.keyId !== algorithmId ||
      key.encoding !== "base64url" ||
      !/^[A-Za-z0-9_-]+$/.test(publicKey) ||
      publicKey.length % 4 === 1
    ) {
      throw new Error("Activation recipient key descriptor is not canonical");
    }
    return Object.freeze({
      keyId,
      algorithmId,
      encoding: "base64url" as const,
      publicKey,
    });
  });
  const bindingAlgorithms = keys.map((key) => key.algorithmId);
  const bindingKeyIds = keys.map((key) => key.keyId);
  if (
    !hasUniqueStrings(bindingAlgorithms) ||
    !hasUniqueStrings(bindingKeyIds)
  ) {
    throw new Error("Activation recipient binding contains duplicate public-key algorithms or IDs");
  }

  const enrolledAt = binding.enrolledAt === undefined
    ? undefined
    : requireCanonicalTimestamp(binding.enrolledAt, "recipientKeyBinding.enrolledAt");
  const enrollmentProofId = binding.enrollmentProofId === undefined
    ? undefined
    : requireString(binding.enrollmentProofId, "recipientKeyBinding.enrollmentProofId", 256);

  return Object.freeze({
    fingerprint,
    keys: Object.freeze(keys),
    ...(enrolledAt !== undefined ? { enrolledAt } : {}),
    ...(enrollmentProofId !== undefined ? { enrollmentProofId } : {}),
  });
}

function validateStatementShape(value: unknown): ActivationReceiptStatementV1 {
  const statement = assertPlainRecord(value, "activationReceipt.statement");
  assertExactKeys(statement, STATEMENT_KEYS, "activationReceipt.statement");
  assertNoUndefinedFields(statement, "activationReceipt.statement");
  if (
    statement.protocolVersion !== 1 ||
    statement.payloadSchemaVersion !== 1 ||
    statement.containerVersion !== 1 ||
    statement.purpose !== "activate-license"
  ) {
    throw new Error("Activation receipt protocol version or purpose is unsupported");
  }

  const licenseId = requireString(statement.licenseId, "activationReceipt.statement.licenseId", 256);
  const issuerId = requireString(statement.issuerId, "activationReceipt.statement.issuerId", 256);
  const subjectId = requireString(statement.subjectId, "activationReceipt.statement.subjectId", 256);
  const recipientKeyFingerprint = requireString(
    statement.recipientKeyFingerprint,
    "activationReceipt.statement.recipientKeyFingerprint",
    256,
  );
  const activationId = requireString(statement.activationId, "activationReceipt.statement.activationId", 256);
  const challengeId = requireString(statement.challengeId, "activationReceipt.statement.challengeId", 256);
  const activatedAt = requireCanonicalTimestamp(statement.activatedAt, "activationReceipt.statement.activatedAt");
  const expiresAt = statement.expiresAt === undefined
    ? undefined
    : requireCanonicalTimestamp(statement.expiresAt, "activationReceipt.statement.expiresAt");
  const deviceKeyFingerprint = statement.deviceKeyFingerprint === undefined
    ? undefined
    : requireString(statement.deviceKeyFingerprint, "activationReceipt.statement.deviceKeyFingerprint", 256);
  const seatReference = statement.seatReference === undefined
    ? undefined
    : requireString(statement.seatReference, "activationReceipt.statement.seatReference", 256);
  const activationScope = statement.activationScope === undefined
    ? undefined
    : requireString(statement.activationScope, "activationReceipt.statement.activationScope", 256);

  const authority = assertPlainRecord(statement.activationAuthority, "activationReceipt.statement.activationAuthority");
  assertExactKeys(authority, AUTHORITY_KEYS, "activationReceipt.statement.activationAuthority");
  assertNoUndefinedFields(authority, "activationReceipt.statement.activationAuthority");
  const authorityId = requireString(authority.authorityId, "activationAuthority.authorityId", 256);
  const authorityKeyId = requireString(authority.keyId, "activationAuthority.keyId", 256);

  const digest = assertPlainRecord(statement.finalizedLicenseDigest, "activationReceipt.statement.finalizedLicenseDigest");
  assertExactKeys(digest, DIGEST_KEYS, "activationReceipt.statement.finalizedLicenseDigest");
  assertNoUndefinedFields(digest, "activationReceipt.statement.finalizedLicenseDigest");
  const digestAlgorithm = requireString(digest.algorithm, "finalizedLicenseDigest.algorithm", 64);
  const digestValue = requireString(digest.value, "finalizedLicenseDigest.value", 256);

  assertDenseArray<unknown>(
    statement.requiredAlgorithms,
    "activationReceipt.statement.requiredAlgorithms",
    32,
    1,
  );
  const algorithms = statement.requiredAlgorithms.map((algorithm, index) =>
    requireString(algorithm, `activationReceipt.statement.requiredAlgorithms[${index}]`, 128),
  );
  if (!hasUniqueStrings(algorithms)) {
    throw new Error("Activation algorithm set contains duplicates");
  }

  const binding = validateBinding(statement.recipientKeyBinding);
  if (binding.fingerprint !== recipientKeyFingerprint) {
    throw new Error("Activation recipient key fingerprint does not match its public-key binding");
  }

  return Object.freeze({
    protocolVersion: 1,
    payloadSchemaVersion: 1,
    containerVersion: 1,
    purpose: "activate-license",
    licenseId,
    finalizedLicenseDigest: Object.freeze({
      algorithm: digestAlgorithm,
      value: digestValue,
    }),
    issuerId,
    activationAuthority: Object.freeze({
      authorityId,
      keyId: authorityKeyId,
    }),
    subjectId,
    recipientKeyBinding: binding,
    recipientKeyFingerprint,
    requiredAlgorithms: Object.freeze(algorithms),
    ...(deviceKeyFingerprint !== undefined ? { deviceKeyFingerprint } : {}),
    activationId,
    challengeId,
    activatedAt,
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    ...(seatReference !== undefined ? { seatReference } : {}),
    ...(activationScope !== undefined ? { activationScope } : {}),
  });
}

/**
 * Parse and detach an untrusted JSON activation receipt before it enters a
 * typed verification or CLI boundary. This performs structural validation;
 * cryptographic trust and state validation remain the verifier's job.
 */
export function parseActivationReceiptV1(value: unknown): ActivationReceiptV1 {
  try {
    const receipt = assertPlainRecord(value, "activationReceipt");
    assertExactKeys(receipt, RECEIPT_KEYS, "activationReceipt");
    if (receipt.format !== "MJKLIC-ACTIVATION-RECEIPT" || receipt.version !== 1) {
      throw new MajikLicenseInputError("Activation receipt format or version is unsupported");
    }
    const statement = validateStatementShape(receipt.statement);
    const authoritySignature = cloneAndFreezeJsonObject(
      receipt.authoritySignature,
      DEFAULT_LICENSE_LIMITS.maxNestingDepth,
      "activationReceipt.authoritySignature",
      DEFAULT_LICENSE_LIMITS.maxMetadataStringBytes,
    );
    return Object.freeze({
      format: "MJKLIC-ACTIVATION-RECEIPT",
      version: 1,
      statement,
      authoritySignature,
    });
  } catch (error) {
    if (error instanceof MajikLicenseError) throw error;
    throw new MajikLicenseInputError("Activation receipt structure is invalid", { cause: error });
  }
}

function invalid(reasonCode: string): ActivationReceiptVerificationResult {
  return Object.freeze({ valid: false, reasonCode });
}

/**
 * Concrete activation receipt verifier for V1 detached Majik Signature records.
 *
 * This version supports directly trusted activation authorities and requires a
 * durable host state provider to consume the challenge and commit its seat.
 * Trust chains, issuer delegation, and the provider's database implementation
 * remain host/service responsibilities.
 */
export class MajikLicenseActivationReceiptVerifierV1 implements ActivationReceiptVerifier {
  readonly #cbor: DeterministicCborCodec;
  readonly #signature: MajikSignatureAdapter;
  readonly #trust: ActivationAuthorityTrustProvider;
  readonly #state: ActivationStateProvider;
  readonly #allowExperimental: boolean;

  /** Configure deterministic CBOR, detached-signature verification, independent activation-authority trust, and durable challenge/seat state. */
  constructor(options: {
    readonly cbor: DeterministicCborCodec;
    readonly signatureAdapter: MajikSignatureAdapter;
    readonly authorityTrustProvider: ActivationAuthorityTrustProvider;
    readonly activationStateProvider: ActivationStateProvider;
    readonly allowExperimental?: boolean;
  }) {
    if (!options?.cbor || typeof options.cbor.encode !== "function") {
      throw new MajikLicenseConfigurationError("Activation receipt verifier requires deterministic CBOR");
    }
    if (!options.signatureAdapter ||
        typeof options.signatureAdapter.resolveAlgorithms !== "function" ||
        typeof options.signatureAdapter.verifyDetached !== "function") {
      throw new MajikLicenseConfigurationError("Activation receipt verifier requires detached Majik Signature V2 verification");
    }
    if (!options.authorityTrustProvider ||
        typeof options.authorityTrustProvider.resolve !== "function") {
      throw new MajikLicenseConfigurationError("Activation receipt verifier requires an independent activation-authority trust provider");
    }
    if (!options.activationStateProvider ||
        typeof options.activationStateProvider.issueChallenge !== "function" ||
        typeof options.activationStateProvider.consumeChallenge !== "function") {
      throw new MajikLicenseConfigurationError("Activation receipt verifier requires a durable activation-state provider");
    }
    this.#cbor = options.cbor;
    this.#signature = options.signatureAdapter;
    this.#trust = options.authorityTrustProvider;
    this.#state = options.activationStateProvider;
    this.#allowExperimental = options.allowExperimental === true;
    Object.freeze(this);
  }

  /** Verify the detached activation receipt against the trusted authority, exact license/subject/key context, and one-time activation state. */
  async verify(
    input: ActivationReceiptV1,
    context: ActivationReceiptVerificationContext,
  ): Promise<ActivationReceiptVerificationResult> {
    try {
      if (!input || typeof input !== "object" || Array.isArray(input)) return invalid("ACTIVATION_RECEIPT_INVALID");
      const receiptRecord = assertPlainRecord(input, "activationReceipt");
      assertExactKeys(receiptRecord, RECEIPT_KEYS, "activationReceipt");
      if (receiptRecord.format !== "MJKLIC-ACTIVATION-RECEIPT" || receiptRecord.version !== 1) {
        return invalid("ACTIVATION_RECEIPT_VERSION_UNSUPPORTED");
      }
      const receipt = parseActivationReceiptV1(receiptRecord);
      const { statement, authoritySignature } = receipt;
      if (!context || typeof context !== "object") return invalid("ACTIVATION_CONTEXT_INVALID");
      assertCanonicalTimestampGuard(context.now, "activationContext.now");
      assertCanonicalTimestampGuard(context.licenseIssuedAt, "activationContext.licenseIssuedAt");
      if (context.licenseNotBefore !== undefined) assertCanonicalTimestampGuard(context.licenseNotBefore, "activationContext.licenseNotBefore");
      if (context.licenseExpiresAt !== undefined) assertCanonicalTimestampGuard(context.licenseExpiresAt, "activationContext.licenseExpiresAt");
      if (
        statement.licenseId !== context.licenseId ||
        !sameDigest(statement.finalizedLicenseDigest, context.finalizedLicenseDigest) ||
        statement.issuerId !== context.issuerId ||
        statement.subjectId !== context.subjectId ||
        statement.recipientKeyFingerprint !== context.recipientKeyFingerprint
      ) {
        return invalid("ACTIVATION_RECEIPT_CONTEXT_MISMATCH");
      }
      let firstTimeEnrollment:
        | {
            readonly recipientKeyEnrollment: "first-time";
            readonly recipientKeyBindingDigest: LicenseDigest;
            readonly recipientKeyAlgorithms: readonly string[];
          }
        | undefined;
      if (context.recipientKeyEnrollment === "first-time") {
        if (context.expectedSubjectKeyBinding !== undefined) {
          return invalid("ACTIVATION_CONTEXT_INVALID");
        }
        if (
          statement.recipientKeyBinding.enrolledAt !== undefined ||
          statement.recipientKeyBinding.enrollmentProofId !== undefined
        ) {
          return invalid("ACTIVATION_FIRST_TIME_BINDING_HAS_ISSUER_PROVENANCE");
        }
        let recipientKeyBindingDigest: LicenseDigest;
        try {
          recipientKeyBindingDigest = computeActivationRecipientKeyBindingDigestV1(
            statement.recipientKeyBinding,
            this.#cbor,
          );
        } catch {
          return invalid("ACTIVATION_RECIPIENT_KEY_BINDING_INVALID");
        }
        const recipientKeyAlgorithms = statement.recipientKeyBinding.keys
          .map((key) => key.algorithmId)
          .sort();
        let recipientAlgorithms: ResolvedSignatureAlgorithms;
        try {
          recipientAlgorithms = this.#signature.resolveAlgorithms({
            requested: recipientKeyAlgorithms,
            allowExperimental: this.#allowExperimental,
          });
        } catch {
          return invalid("ACTIVATION_RECIPIENT_KEY_ALGORITHM_UNSUPPORTED");
        }
        if (!sameStrings(recipientKeyAlgorithms, recipientAlgorithms.algorithmIds)) {
          return invalid("ACTIVATION_RECIPIENT_KEY_ALGORITHM_SET_INVALID");
        }
        const recipientSigner = buildSignerDescriptorFromBinding(
          statement.recipientKeyBinding,
          recipientAlgorithms.algorithmIds,
        );
        if (!recipientSigner.success) {
          return invalid("ACTIVATION_RECIPIENT_KEY_BINDING_INVALID");
        }
        firstTimeEnrollment = {
          recipientKeyEnrollment: "first-time",
          recipientKeyBindingDigest,
          recipientKeyAlgorithms: Object.freeze([...recipientKeyAlgorithms]),
        };
      } else {
        if (!context.expectedSubjectKeyBinding) {
          return invalid("ACTIVATION_SUBJECT_KEY_BINDING_REQUIRED");
        }
        if (
          context.expectedSubjectKeyBinding.fingerprint !== context.recipientKeyFingerprint ||
          stableBinding(statement.recipientKeyBinding) !== stableBinding(context.expectedSubjectKeyBinding)
        ) {
          return invalid("ACTIVATION_RECIPIENT_KEY_BINDING_MISMATCH");
        }
      }
      if (
        statement.deviceKeyFingerprint !== context.deviceKeyFingerprint ||
        (context.deviceKeyFingerprint !== undefined && statement.deviceKeyFingerprint === undefined)
      ) {
        return invalid("ACTIVATION_DEVICE_KEY_MISMATCH");
      }

      const activatedAtMs = Date.parse(statement.activatedAt);
      const nowMs = Date.parse(context.now);
      const licenseStartMs = Math.max(
        Date.parse(context.licenseIssuedAt),
        Date.parse(context.licenseNotBefore ?? context.licenseIssuedAt),
      );
      const licenseExpiryMs = context.licenseExpiresAt === undefined
        ? undefined
        : Date.parse(context.licenseExpiresAt);
      if (nowMs < licenseStartMs || (licenseExpiryMs !== undefined && nowMs >= licenseExpiryMs)) {
        return invalid("ACTIVATION_LICENSE_NOT_CURRENTLY_VALID");
      }
      const receiptExpiryMs = statement.expiresAt === undefined
        ? undefined
        : Date.parse(statement.expiresAt);
      if (
        activatedAtMs < licenseStartMs ||
        activatedAtMs > nowMs ||
        (licenseExpiryMs !== undefined && activatedAtMs >= licenseExpiryMs) ||
        (receiptExpiryMs !== undefined && (
          receiptExpiryMs <= nowMs ||
          activatedAtMs >= receiptExpiryMs ||
          (licenseExpiryMs !== undefined && receiptExpiryMs > licenseExpiryMs)
        ))
      ) {
        return invalid("ACTIVATION_RECEIPT_VALIDITY_INVALID");
      }
      let resolved: ResolvedSignatureAlgorithms;
      try {
        resolved = this.#signature.resolveAlgorithms({
          requested: statement.requiredAlgorithms,
          allowExperimental: this.#allowExperimental,
        });
      } catch {
        return invalid("ACTIVATION_ALGORITHM_UNSUPPORTED");
      }
      if (!sameStrings(statement.requiredAlgorithms, resolved.algorithmIds)) {
        return invalid("ACTIVATION_ALGORITHM_SET_INVALID");
      }

      const authority = statement.activationAuthority;
      let trusted: TrustedActivationAuthority | undefined;
      try {
        trusted = await this.#trust.resolve(authority.authorityId, authority.keyId);
      } catch {
        return invalid("ACTIVATION_AUTHORITY_TRUST_UNAVAILABLE");
      }
      if (!trusted) return invalid("ACTIVATION_AUTHORITY_NOT_TRUSTED");
      if (
        trusted.authorityId !== authority.authorityId ||
        trusted.keyId !== authority.keyId ||
        (trusted.status !== "active" && trusted.status !== "retired" && trusted.status !== "revoked") ||
        typeof trusted.signerId !== "string" ||
        trusted.signerId.length === 0
      ) {
        return invalid("ACTIVATION_AUTHORITY_TRUST_INVALID");
      }
      if (trusted.status === "revoked") return invalid("ACTIVATION_AUTHORITY_REVOKED");
      assertDenseArray<unknown>(trusted.keys, "trustedActivationAuthority.keys", 32, 1);
      assertString(trusted.signerId, "trustedActivationAuthority.signerId", 256);
      if (trusted.allowedIssuerIds !== undefined) {
        assertDenseArray<unknown>(trusted.allowedIssuerIds, "trustedActivationAuthority.allowedIssuerIds", 256);
        if (trusted.allowedIssuerIds.some((issuerId) => typeof issuerId !== "string" || issuerId.length === 0) ||
            !trusted.allowedIssuerIds.includes(context.issuerId)) {
          return invalid("ACTIVATION_AUTHORITY_NOT_ALLOWED_FOR_ISSUER");
        }
      }
      if (trusted.notBefore !== undefined) {
        assertCanonicalTimestampGuard(trusted.notBefore, "trustedActivationAuthority.notBefore");
        if (activatedAtMs < Date.parse(trusted.notBefore)) return invalid("ACTIVATION_AUTHORITY_NOT_YET_VALID");
      }
      if (trusted.expiresAt !== undefined) {
        assertCanonicalTimestampGuard(trusted.expiresAt, "trustedActivationAuthority.expiresAt");
        if (activatedAtMs >= Date.parse(trusted.expiresAt)) return invalid("ACTIVATION_AUTHORITY_KEY_EXPIRED");
      }
      if (trusted.retiredAt !== undefined) {
        assertCanonicalTimestampGuard(trusted.retiredAt, "trustedActivationAuthority.retiredAt");
        if (activatedAtMs >= Date.parse(trusted.retiredAt)) return invalid("ACTIVATION_AUTHORITY_RETIRED");
      } else if (trusted.status === "retired") {
        return invalid("ACTIVATION_AUTHORITY_RETIRED");
      }

      let expectedSigner: SignerDescriptor;
      try {
        expectedSigner = trustedSignerDescriptor(trusted, resolved.algorithmIds);
      } catch {
        return invalid("ACTIVATION_AUTHORITY_KEY_INVALID");
      }
      const encoded = encodeActivationReceiptStatementV1(this.#cbor, statement);
      const verifyDetached = this.#signature.verifyDetached;
      if (typeof verifyDetached !== "function") {
        throw new MajikLicenseConfigurationError(
          "Activation receipt verification requires detached-signature verification support",
        );
      }
      const signatureValid = await verifyDetached.call(this.#signature, {
        record: authoritySignature,
        payload: encoded,
        domain: MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN,
        requiredAlgorithms: resolved.algorithmIds,
        expectedSigner,
        allowExperimental: this.#allowExperimental,
        expectedTimestamp: statement.activatedAt,
        expectedValidUntil: statement.expiresAt,
        now: context.now,
      });
      if (!signatureValid) return invalid("ACTIVATION_RECEIPT_SIGNATURE_INVALID");

      let stateResult: ActivationStateConsumptionResult;
      try {
        const consumptionBase = {
          activationAuthority: statement.activationAuthority,
          challengeId: statement.challengeId,
          activationId: statement.activationId,
          licenseId: context.licenseId,
          finalizedLicenseDigest: context.finalizedLicenseDigest,
          issuerId: context.issuerId,
          subjectId: context.subjectId,
          recipientKeyFingerprint: context.recipientKeyFingerprint,
          requiredAlgorithms: statement.requiredAlgorithms,
          ...(context.deviceKeyFingerprint !== undefined
            ? { deviceKeyFingerprint: context.deviceKeyFingerprint }
            : {}),
          activatedAt: statement.activatedAt,
          ...(statement.expiresAt !== undefined ? { expiresAt: statement.expiresAt } : {}),
          ...(statement.seatReference !== undefined ? { seatReference: statement.seatReference } : {}),
          ...(statement.activationScope !== undefined ? { activationScope: statement.activationScope } : {}),
        } as const;
        stateResult = firstTimeEnrollment
          ? await this.#state.consumeChallenge({ ...consumptionBase, ...firstTimeEnrollment })
          : await this.#state.consumeChallenge(consumptionBase);
      } catch {
        return invalid("ACTIVATION_STATE_UNAVAILABLE");
      }

      if (!stateResult || typeof stateResult !== "object" || typeof stateResult.status !== "string") {
        return invalid("ACTIVATION_STATE_RESULT_INVALID");
      }

      switch (stateResult.status) {
        case "consumed":
        case "already-active":
          return Object.freeze({ valid: true });
        case "challenge-not-found":
          return invalid("ACTIVATION_CHALLENGE_NOT_FOUND");
        case "challenge-expired":
          return invalid("ACTIVATION_CHALLENGE_EXPIRED");
        case "challenge-binding-mismatch":
          return invalid("ACTIVATION_CHALLENGE_BINDING_MISMATCH");
        case "replay-detected":
          return invalid("ACTIVATION_REPLAY_DETECTED");
        case "activation-id-conflict":
          return invalid("ACTIVATION_ID_CONFLICT");
        case "seat-limit-exceeded":
          return invalid("ACTIVATION_SEAT_LIMIT_EXCEEDED");
        case "seat-reservation-invalid":
          return invalid("ACTIVATION_SEAT_RESERVATION_INVALID");
      }
      return invalid("ACTIVATION_STATE_RESULT_INVALID");
    } catch {
      return invalid("ACTIVATION_RECEIPT_INVALID");
    }
  }
}
