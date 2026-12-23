import {
  MajikHash,
  MajikSignatureEnvelopeV2,
  type ExpectedSignerV2,
} from "@majikah/majik-signature";
import {
  MajikLicenseConfigurationError,
  MajikLicenseError,
} from "../core/errors/index.js";
import { MajikLicense } from "../core/model/majik-license.js";
import type { VerificationOptions } from "../core/types/options.js";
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
import { assertCanonicalTimestamp, isJsonObjectValue } from "../core/validation/guards.js";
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
} from "../protocol/v1/canonical.js";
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

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64UrlToBase64(value: unknown, field: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !/^[A-Za-z0-9_-]+$/.test(value) ||
    value.length % 4 === 1
  ) {
    throw new Error(field + " must be canonical unpadded Base64url");
  }
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  const canonical = bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
  if (canonical !== value) throw new Error(field + " must be canonical unpadded Base64url");
  return bytesToBase64(bytes);
}

function sameStrings(left: readonly string[], right: readonly string[]): boolean {
  if (new Set(left).size !== left.length || new Set(right).size !== right.length) return false;
  const a = [...left].sort();
  const b = [...right].sort();
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

function sameSignerSets(
  left: readonly ExpectedSignerV2[],
  right: readonly ExpectedSignerV2[],
): boolean {
  const normalize = (signers: readonly ExpectedSignerV2[]) => signers
    .map((signer) => ({
      signerId: signer.signerId,
      keys: [...signer.keys]
        .map((key) => ({ id: key.id, publicKey: key.publicKey }))
        .sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    }))
    .sort((a, b) => a.signerId < b.signerId ? -1 : a.signerId > b.signerId ? 1 : 0);
  return JSON.stringify(normalize(left)) === JSON.stringify(normalize(right));
}

function toExpectedSigner(descriptor: SignerDescriptor): ExpectedSignerV2 {
  const keyIds = toMajikKeyIds(
    descriptor.keys.map((key) => key.algorithmId),
    `signer ${descriptor.signerId} algorithms`,
  );
  const keys = descriptor.keys.map((key) => {
    const id = keyIds.find((candidate) => candidate === key.algorithmId);
    if (!id || key.keyId !== key.algorithmId || key.encoding !== "base64url") {
      throw new Error("Signer " + descriptor.signerId + " has a non-canonical public-key descriptor");
    }
    return Object.freeze({
      id,
      publicKey: base64UrlToBase64(key.publicKey, "signer public key"),
    });
  });
  return Object.freeze({
    signerId: descriptor.signerId,
    keys: Object.freeze(keys.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
  });
}

function descriptorFromTrustedKey(
  trusted: TrustedIssuerKey,
  algorithmIds: readonly string[],
): SignerDescriptor {
  if (!Array.isArray(trusted.keys)) throw new Error("Trusted issuer has no public-key descriptors");
  const keys = algorithmIds.map((algorithmId) => {
    const matches = trusted.keys.filter((key) => key.algorithmId === algorithmId);
    if (matches.length !== 1) {
      throw new Error("Trusted issuer must contain exactly one key for " + algorithmId);
    }
    const key = matches[0];
    if (!key) throw new Error("Trusted issuer must contain exactly one key for " + algorithmId);
    if (key.keyId !== key.algorithmId || key.encoding !== "base64url") {
      throw new Error("Trusted issuer public-key descriptor is not canonical");
    }
    base64UrlToBase64(key.publicKey, "trusted issuer public key");
    return Object.freeze({ ...key });
  });
  return Object.freeze({ signerId: trusted.signerId, keys: Object.freeze(keys) });
}

function descriptorFromBinding(
  binding: SubjectKeyBinding,
  algorithmIds: readonly string[],
): SignerDescriptor {
  const keys = Array.from(binding.keys);
  if (
    keys.length !== algorithmIds.length ||
    !sameStrings(keys.map((key) => key.algorithmId), algorithmIds) ||
    keys.some((key) => key.keyId !== key.algorithmId || key.encoding !== "base64url")
  ) {
    throw new Error("Subject acceptance-key binding does not contain the exact issuer algorithm set");
  }
  for (const key of keys) base64UrlToBase64(key.publicKey, "subject public key");
  return Object.freeze({
    signerId: binding.fingerprint,
    keys: Object.freeze(keys.map((key) => Object.freeze({ ...key }))),
  });
}

function digestBytes(bytes: Uint8Array): LicenseDigest {
  const digest = MajikHash.digest(bytes).toJSON();
  return Object.freeze({
    algorithm: digest.alg.replace(/^hash:/, ""),
    value: digest.hash,
  });
}

function sameDigest(left: LicenseDigest, right: LicenseDigest): boolean {
  return left.algorithm === right.algorithm && left.value === right.value;
}

function stableVersionParts(value: string): bigint[] | undefined {
  if (typeof value !== "string" || value.length > 128 || !/^\d+(?:\.\d+)*$/.test(value)) return undefined;
  return value.split(".").map((part) => BigInt(part));
}

function compareVersions(left: string, right: string): number | undefined {
  const a = stableVersionParts(left);
  const b = stableVersionParts(right);
  if (!a || !b) return undefined;
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    const av = a[index] ?? 0n;
    const bv = b[index] ?? 0n;
    if (av < bv) return -1;
    if (av > bv) return 1;
  }
  return 0;
}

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
  readonly #canonicalizer: DeterministicCborV1PayloadCanonicalizer;
  readonly #signatureWire: MajikSignatureV2CborWireCodec;
  readonly #allowExperimental: boolean;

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

    this.#factory = options.factory;
    this.#cbor = options.cbor;
    this.#signature = options.signatureAdapter;
    this.#issuerTrust = options.issuerTrustProvider;
    this.#activationVerifier = options.activationReceiptVerifier;
    this.#revocationProvider = options.revocationProvider;
    this.#criticalExtensionEvaluator = options.criticalExtensionEvaluator;
    this.#canonicalizer = new DeterministicCborV1PayloadCanonicalizer(options.cbor);
    this.#signatureWire = new MajikSignatureV2CborWireCodec();
    this.#allowExperimental = options.allowExperimental === true;
    Object.freeze(this);
  }

  async verifyDetailed(
    input: LicenseVerificationInput,
    options: VerificationOptions = {},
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
      if (new Set(signerDescriptors.map((item) => item.signerId)).size !== signerDescriptors.length) {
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

    if (payload.deviceBindingPolicy?.mode === "registered-key") {
      addIssue("device", "DEVICE_PROOF_REQUIRED", "This license requires registered-device proof; a device proof verifier is not configured in this verification flow.");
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
          const matches = subject?.keyBindings?.filter((binding) =>
            binding.fingerprint === receiptStatement.recipientKeyFingerprint,
          ) ?? [];
          const matchedBinding = matches[0];
          const exactLicenseDigest = digestBytes(license.toBytes());
          const receiptDigest = receiptStatement.finalizedLicenseDigest;
          const receiptDigestWellFormed = Boolean(
            receiptDigest &&
            typeof receiptDigest === "object" &&
            typeof receiptDigest.algorithm === "string" &&
            typeof receiptDigest.value === "string",
          );
          if (
            receipt.format !== "MJKLIC-ACTIVATION-RECEIPT" ||
            receipt.version !== 1 ||
            receiptStatement.purpose !== "activate-license" ||
            !receiptStatement.activationAuthority ||
            typeof receiptStatement.activationAuthority.authorityId !== "string" ||
            typeof receiptStatement.activationAuthority.keyId !== "string" ||
            !subject ||
            !matchedBinding ||
            matches.length !== 1 ||
            receiptStatement.recipientKeyBinding?.fingerprint !== receiptStatement.recipientKeyFingerprint ||
            receiptStatement.licenseId !== payload.licenseId ||
            receiptStatement.issuerId !== payload.issuer.issuerId ||
            receiptStatement.subjectId !== options.subjectId ||
            !receiptDigestWellFormed ||
            !sameDigest(receiptDigest, exactLicenseDigest)
          ) {
            activationStatus = "invalid";
            addIssue("activation", "ACTIVATION_RECEIPT_BINDING_INVALID", "Activation receipt does not bind this exact finalized license, issuer, subject, and issuer-signed recipient key.");
          } else {
            try {
              const activationResult = await this.#activationVerifier.verify(receipt, {
                licenseId: payload.licenseId,
                finalizedLicenseDigest: exactLicenseDigest,
                issuerId: payload.issuer.issuerId,
                subjectId: options.subjectId,
                recipientKeyFingerprint: matchedBinding.fingerprint,
                expectedSubjectKeyBinding: matchedBinding,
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
              });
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

    return finish(true, activationStatus);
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
