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
import { assertCanonicalTimestamp, assertDenseArray, assertExactKeys, assertPlainRecord, assertString, cloneAndFreezeJsonObject } from "../core/validation/guards.js";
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

function sameDigest(left: LicenseDigest, right: LicenseDigest): boolean {
  return left.algorithm === right.algorithm && left.value === right.value;
}

function sameStrings(left: readonly string[], right: readonly string[]): boolean {
  if (new Set(left).size !== left.length || new Set(right).size !== right.length) return false;
  const a = [...left].sort();
  const b = [...right].sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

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
  return JSON.stringify({
    fingerprint: binding.fingerprint,
    keys,
    ...(binding.enrolledAt !== undefined ? { enrolledAt: binding.enrolledAt } : {}),
    ...(binding.enrollmentProofId !== undefined ? { enrollmentProofId: binding.enrollmentProofId } : {}),
  });
}

function base64UrlToBase64(value: string): string {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  return btoa(binary);
}

function trustedSignerDescriptor(
  trusted: TrustedActivationAuthority,
  algorithms: readonly string[],
): SignerDescriptor {
  const selected = algorithms.map((algorithmId) => {
    const matches = trusted.keys.filter((key) => key.algorithmId === algorithmId);
    if (matches.length !== 1) throw new Error("Activation authority key set is incomplete or ambiguous");
    const key = matches[0];
    if (!key) throw new Error("Activation authority key set is incomplete or ambiguous");
    if (key.keyId !== key.algorithmId || key.encoding !== "base64url") {
      throw new Error("Activation authority public-key descriptor is not canonical");
    }
    assertString(key.publicKey, "activationAuthority.publicKey", 8192);
    if (!/^[A-Za-z0-9_-]+$/.test(key.publicKey) || key.publicKey.length % 4 === 1) {
      throw new Error("Activation authority public key is not canonical Base64url");
    }
    const base64 = base64UrlToBase64(key.publicKey);
    const bytes = Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
    const canonical = btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    if (canonical !== key.publicKey) throw new Error("Activation authority public key is not canonical Base64url");
    return Object.freeze({
      keyId: key.keyId,
      algorithmId: key.algorithmId,
      encoding: "base64url" as const,
      publicKey: key.publicKey,
    });
  });
  return Object.freeze({
    signerId: trusted.signerId,
    keys: Object.freeze(selected),
  });
}

function validatedString(value: unknown, field: string, maximumLength: number): string {
  assertString(value, field, maximumLength);
  return value;
}

function validatedTimestamp(value: unknown, field: string): string {
  assertCanonicalTimestamp(value, field);
  return value;
}

function assertNoUndefinedFields(record: Record<string, unknown>, field: string): void {
  for (const key of Object.keys(record)) {
    if (record[key] === undefined) throw new Error(`${field}.${key} must not be undefined`);
  }
}

function validateBinding(value: unknown): SubjectKeyBinding {
  const binding = assertPlainRecord(value, "activationReceipt.statement.recipientKeyBinding");
  assertExactKeys(binding, BINDING_KEYS, "activationReceipt.statement.recipientKeyBinding");
  assertNoUndefinedFields(binding, "activationReceipt.statement.recipientKeyBinding");
  const fingerprint = validatedString(binding.fingerprint, "recipientKeyBinding.fingerprint", 256);
  assertDenseArray<unknown>(binding.keys, "recipientKeyBinding.keys", 32, 1);
  const keys = binding.keys.map((value, index) => {
    const field = `recipientKeyBinding.keys[${index}]`;
    const key = assertPlainRecord(value, field);
    assertExactKeys(key, PUBLIC_KEY_KEYS, field);
    assertNoUndefinedFields(key, field);
    const keyId = validatedString(key.keyId, `${field}.keyId`, 256);
    const algorithmId = validatedString(key.algorithmId, `${field}.algorithmId`, 128);
    const publicKey = validatedString(key.publicKey, `${field}.publicKey`, 8192);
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
    new Set(bindingAlgorithms).size !== bindingAlgorithms.length ||
    new Set(bindingKeyIds).size !== bindingKeyIds.length
  ) {
    throw new Error("Activation recipient binding contains duplicate public-key algorithms or IDs");
  }

  const enrolledAt = binding.enrolledAt === undefined
    ? undefined
    : validatedTimestamp(binding.enrolledAt, "recipientKeyBinding.enrolledAt");
  const enrollmentProofId = binding.enrollmentProofId === undefined
    ? undefined
    : validatedString(binding.enrollmentProofId, "recipientKeyBinding.enrollmentProofId", 256);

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

  const licenseId = validatedString(statement.licenseId, "activationReceipt.statement.licenseId", 256);
  const issuerId = validatedString(statement.issuerId, "activationReceipt.statement.issuerId", 256);
  const subjectId = validatedString(statement.subjectId, "activationReceipt.statement.subjectId", 256);
  const recipientKeyFingerprint = validatedString(
    statement.recipientKeyFingerprint,
    "activationReceipt.statement.recipientKeyFingerprint",
    256,
  );
  const activationId = validatedString(statement.activationId, "activationReceipt.statement.activationId", 256);
  const challengeId = validatedString(statement.challengeId, "activationReceipt.statement.challengeId", 256);
  const activatedAt = validatedTimestamp(statement.activatedAt, "activationReceipt.statement.activatedAt");
  const expiresAt = statement.expiresAt === undefined
    ? undefined
    : validatedTimestamp(statement.expiresAt, "activationReceipt.statement.expiresAt");
  const deviceKeyFingerprint = statement.deviceKeyFingerprint === undefined
    ? undefined
    : validatedString(statement.deviceKeyFingerprint, "activationReceipt.statement.deviceKeyFingerprint", 256);
  const seatReference = statement.seatReference === undefined
    ? undefined
    : validatedString(statement.seatReference, "activationReceipt.statement.seatReference", 256);
  const activationScope = statement.activationScope === undefined
    ? undefined
    : validatedString(statement.activationScope, "activationReceipt.statement.activationScope", 256);

  const authority = assertPlainRecord(statement.activationAuthority, "activationReceipt.statement.activationAuthority");
  assertExactKeys(authority, AUTHORITY_KEYS, "activationReceipt.statement.activationAuthority");
  assertNoUndefinedFields(authority, "activationReceipt.statement.activationAuthority");
  const authorityId = validatedString(authority.authorityId, "activationAuthority.authorityId", 256);
  const authorityKeyId = validatedString(authority.keyId, "activationAuthority.keyId", 256);

  const digest = assertPlainRecord(statement.finalizedLicenseDigest, "activationReceipt.statement.finalizedLicenseDigest");
  assertExactKeys(digest, DIGEST_KEYS, "activationReceipt.statement.finalizedLicenseDigest");
  assertNoUndefinedFields(digest, "activationReceipt.statement.finalizedLicenseDigest");
  const digestAlgorithm = validatedString(digest.algorithm, "finalizedLicenseDigest.algorithm", 64);
  const digestValue = validatedString(digest.value, "finalizedLicenseDigest.value", 256);

  assertDenseArray<unknown>(
    statement.requiredAlgorithms,
    "activationReceipt.statement.requiredAlgorithms",
    32,
    1,
  );
  const algorithms = statement.requiredAlgorithms.map((algorithm, index) =>
    validatedString(algorithm, `activationReceipt.statement.requiredAlgorithms[${index}]`, 128),
  );
  if (new Set(algorithms).size !== algorithms.length) {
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
      assertCanonicalTimestamp(context.now, "activationContext.now");
      assertCanonicalTimestamp(context.licenseIssuedAt, "activationContext.licenseIssuedAt");
      if (context.licenseNotBefore !== undefined) assertCanonicalTimestamp(context.licenseNotBefore, "activationContext.licenseNotBefore");
      if (context.licenseExpiresAt !== undefined) assertCanonicalTimestamp(context.licenseExpiresAt, "activationContext.licenseExpiresAt");
      if (
        statement.licenseId !== context.licenseId ||
        !sameDigest(statement.finalizedLicenseDigest, context.finalizedLicenseDigest) ||
        statement.issuerId !== context.issuerId ||
        statement.subjectId !== context.subjectId ||
        statement.recipientKeyFingerprint !== context.recipientKeyFingerprint
      ) {
        return invalid("ACTIVATION_RECEIPT_CONTEXT_MISMATCH");
      }
      if (!context.expectedSubjectKeyBinding) {
        return invalid("ACTIVATION_SUBJECT_KEY_BINDING_REQUIRED");
      }
      if (
        context.expectedSubjectKeyBinding.fingerprint !== context.recipientKeyFingerprint ||
        stableBinding(statement.recipientKeyBinding) !== stableBinding(context.expectedSubjectKeyBinding)
      ) {
        return invalid("ACTIVATION_RECIPIENT_KEY_BINDING_MISMATCH");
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
        assertCanonicalTimestamp(trusted.notBefore, "trustedActivationAuthority.notBefore");
        if (activatedAtMs < Date.parse(trusted.notBefore)) return invalid("ACTIVATION_AUTHORITY_NOT_YET_VALID");
      }
      if (trusted.expiresAt !== undefined) {
        assertCanonicalTimestamp(trusted.expiresAt, "trustedActivationAuthority.expiresAt");
        if (activatedAtMs >= Date.parse(trusted.expiresAt)) return invalid("ACTIVATION_AUTHORITY_KEY_EXPIRED");
      }
      if (trusted.retiredAt !== undefined) {
        assertCanonicalTimestamp(trusted.retiredAt, "trustedActivationAuthority.retiredAt");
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
        stateResult = await this.#state.consumeChallenge({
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
        });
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
