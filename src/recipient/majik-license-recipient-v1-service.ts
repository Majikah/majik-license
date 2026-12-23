import { MajikHash, MajikSignatureEnvelopeV2, type ExpectedSignerV2 } from "@majikah/majik-signature";
import {
  MajikLicenseAuthorizationError,
  MajikLicenseConfigurationError,
  MajikLicenseInputError,
  MajikLicensePolicyError,
  MajikLicenseTrustError,
  MajikLicenseValidityError,
} from "../core/errors/index.js";
import { MJKLIC_V1_CBOR_OPTIONS, type DeterministicCborCodec } from "../core/cbor/types.js";
import { toCborValue } from "../core/cbor/value.js";
import { MajikLicense } from "../core/model/majik-license.js";
import type { IssuerTrustProvider, TrustedIssuerKey } from "../core/types/issuer.js";
import type { LicensePayloadV1 } from "../core/types/payload.js";
import type {
  MajikSignatureEnvelopeV2Data,
  RecipientAcceptanceStatementV1,
} from "../core/types/proofs.js";
import type { PublicKeyDescriptor, SignerDescriptor, SubjectKeyBinding } from "../core/types/key.js";
import type { SubjectId } from "../core/types/common.js";
import type { MajikLicenseFactory } from "../factory/majik-license-factory.js";
import { assertCanonicalTimestamp, assertPlainRecord } from "../core/validation/guards.js";
import {
  DeterministicCborV1PayloadCanonicalizer,
  MJKLIC_V1_ACCEPTANCE_DOMAIN,
  MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
} from "../protocol/v1/canonical.js";
import type { MajikSignatureAdapter } from "../adapters/majik-signature/types.js";
import { toMajikKeyIds } from "../adapters/majik-signature/key-ids.js";
import { toMajikSignatureEnvelopeV2Data } from "../adapters/majik-signature/sdk-data.js";
import type { MajikLicenseRecipientPort, RecipientAcceptOptions } from "./types.js";

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64UrlToBase64(value: unknown, field: string): string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !/^[A-Za-z0-9_-]+$/.test(value) ||
    value.length % 4 === 1
  ) {
    throw new MajikLicenseInputError(field + " must be canonical unpadded Base64url");
  }
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch (error) {
    throw new MajikLicenseInputError(field + " is not valid Base64url", { cause: error });
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (bytesToBase64Url(bytes) !== value) {
    throw new MajikLicenseInputError(field + " must use canonical unpadded Base64url");
  }
  return bytesToBase64(bytes);
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    const encoded = JSON.stringify(value);
    return encoded === undefined ? "undefined" : encoded;
  }
  if (Array.isArray(value)) return "[" + value.map(stableJson).join(",") + "]";
  const record = assertPlainRecord(value, "stable JSON value");
  return "{" + Object.keys(record).sort().map((key) =>
    JSON.stringify(key) + ":" + stableJson(record[key]),
  ).join(",") + "}";
}

function sortedUnique(values: readonly string[]): readonly string[] {
  return Object.freeze([...new Set(values)].sort((left, right) =>
    left < right ? -1 : left > right ? 1 : 0,
  ));
}

function sameStrings(left: readonly string[], right: readonly string[]): boolean {
  const a = sortedUnique(left);
  const b = sortedUnique(right);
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
  return stableJson(normalize(left)) === stableJson(normalize(right));
}

function toExpectedSigner(descriptor: SignerDescriptor): ExpectedSignerV2 {
  const keyIds = toMajikKeyIds(
    descriptor.keys.map((key) => key.algorithmId),
    `signer ${descriptor.signerId} algorithms`,
  );
  const keys = descriptor.keys.map((key) => {
    const id = keyIds.find((candidate) => candidate === key.algorithmId);
    if (!id || key.keyId !== key.algorithmId || key.encoding !== "base64url") {
      throw new MajikLicenseInputError(
        "Signer " + descriptor.signerId + " has a non-canonical public-key descriptor",
      );
    }
    return Object.freeze({
      id,
      publicKey: base64UrlToBase64(key.publicKey, "signer " + descriptor.signerId + " public key"),
    });
  });
  return Object.freeze({
    signerId: descriptor.signerId,
    keys: Object.freeze(keys.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
  });
}

function digestToLicenseValue(bytes: Uint8Array): { readonly algorithm: string; readonly value: string } {
  const digest = MajikHash.digest(bytes).toJSON();
  return Object.freeze({
    algorithm: digest.alg.replace(/^hash:/, ""),
    value: digest.hash,
  });
}

export interface MajikLicenseRecipientV1ServiceOptions {
  readonly factory: MajikLicenseFactory;
  readonly cbor: DeterministicCborCodec;
  readonly signatureAdapter: MajikSignatureAdapter;
  /** Independently configured issuer trust; never populated from the license document. */
  readonly issuerTrustProvider: IssuerTrustProvider;
  /** Experimental signature algorithms require explicit service-level opt-in. */
  readonly allowExperimental?: boolean;
}

interface VerifiedPendingEnvelope {
  readonly algorithmIds: readonly string[];
  readonly signerAllowlist: readonly SignerDescriptor[];
  readonly signerDescriptorsBySubject: ReadonlyMap<string, SignerDescriptor>;
  readonly acceptedSubjectIds: ReadonlySet<string>;
}

/**
 * Recipient-side MJKLIC V1 acceptance service.
 *
 * It resolves issuer trust outside the document, verifies the exact issuer-
 * signed payload and any prior acceptance records, then appends one
 * purpose-specific acceptance signature for the authenticated local subject.
 */
export class MajikLicenseRecipientV1Service implements MajikLicenseRecipientPort {
  readonly #factory: MajikLicenseFactory;
  readonly #cbor: DeterministicCborCodec;
  readonly #signature: MajikSignatureAdapter;
  readonly #issuerTrust: IssuerTrustProvider;
  readonly #canonicalizer: DeterministicCborV1PayloadCanonicalizer;
  readonly #allowExperimental: boolean;

  constructor(options: MajikLicenseRecipientV1ServiceOptions) {
    if (!options?.factory || typeof options.factory.fromJSON !== "function") {
      throw new MajikLicenseConfigurationError(
        "MajikLicenseRecipientV1Service requires a MajikLicenseFactory",
      );
    }
    if (!options.cbor || typeof options.cbor.encode !== "function") {
      throw new MajikLicenseConfigurationError(
        "MajikLicenseRecipientV1Service requires a deterministic-CBOR codec",
      );
    }
    if (!options.signatureAdapter ||
        typeof options.signatureAdapter.resolveAlgorithms !== "function" ||
        typeof options.signatureAdapter.verify !== "function" ||
        typeof options.signatureAdapter.appendSignature !== "function") {
      throw new MajikLicenseConfigurationError(
        "MajikLicenseRecipientV1Service requires a Majik Signature adapter with verify and append support",
      );
    }
    if (!options.issuerTrustProvider ||
        typeof options.issuerTrustProvider.resolve !== "function") {
      throw new MajikLicenseConfigurationError(
        "MajikLicenseRecipientV1Service requires an independent IssuerTrustProvider",
      );
    }

    this.#factory = options.factory;
    this.#cbor = options.cbor;
    this.#signature = options.signatureAdapter;
    this.#issuerTrust = options.issuerTrustProvider;
    this.#canonicalizer = new DeterministicCborV1PayloadCanonicalizer(options.cbor);
    this.#allowExperimental = options.allowExperimental === true;
    Object.freeze(this);
  }

  async accept(pending: MajikLicense, options: RecipientAcceptOptions): Promise<MajikLicense> {
    if (!(pending instanceof MajikLicense)) {
      throw new MajikLicenseInputError("accept requires a parsed MajikLicense pending document");
    }
    if (pending.isFinalized) {
      throw new MajikLicenseAuthorizationError("A finalized license cannot accept additional signatures");
    }
    if (pending.payload.acceptancePolicy.mode === "none") {
      throw new MajikLicenseAuthorizationError("This license does not request recipient acceptance");
    }
    if (!options || typeof options.subjectId !== "string" ||
        options.subjectId.length === 0 ||
        typeof options.audience !== "string" || options.audience.length === 0 ||
        options.audience.trim() !== options.audience ||
        !options.keyProvider ||
        typeof options.keyProvider.getSubjectKeyBindings !== "function") {
      throw new MajikLicenseInputError(
        "Recipient acceptance requires a subjectId and local MajikKey provider",
      );
    }

    if (!pending.payload.audience.includes(options.audience)) {
      throw new MajikLicenseAuthorizationError(
        "The license is not issued for the requested application audience",
      );
    }
    const now = new Date().toISOString();
    this.#assertPayloadCurrentlyAcceptable(pending.payload, now);
    const envelope = this.#parseEnvelope(pending.document.proofs.signatureEnvelope);
    const verified = await this.#verifyPendingEnvelope(pending.payload, envelope, now);

    const subject = pending.payload.subjects.find((item) =>
      item.subjectId === options.subjectId,
    );
    if (!subject || !subject.acceptanceKeyBindingFingerprint) {
      throw new MajikLicenseAuthorizationError(
        "The requested subject is not designated to accept this license",
      );
    }
    const fingerprint = subject.acceptanceKeyBindingFingerprint;
    if (verified.acceptedSubjectIds.has(options.subjectId)) {
      throw new MajikLicenseAuthorizationError(
        "This subject has already accepted the pending license",
      );
    }

    const issuerBoundDescriptor = verified.signerDescriptorsBySubject.get(options.subjectId);
    if (!issuerBoundDescriptor) {
      throw new MajikLicensePolicyError(
        "The issuer-signed payload does not contain a valid acceptance-key binding for this subject",
      );
    }

    let localBindings: readonly SubjectKeyBinding[];
    try {
      localBindings = await options.keyProvider.getSubjectKeyBindings(options.subjectId);
    } catch (error) {
      throw new MajikLicenseAuthorizationError(
        "Unable to resolve the local subject key binding for recipient acceptance",
        { cause: error },
      );
    }
    if (!Array.isArray(localBindings)) {
      throw new MajikLicenseInputError("Local key provider must return an array of subject key bindings");
    }
    const validatedLocalBindings: readonly SubjectKeyBinding[] = localBindings;
    const matchingBindings = validatedLocalBindings.filter((binding) =>
      binding?.fingerprint === fingerprint,
    );
    if (matchingBindings.length !== 1) {
      throw new MajikLicenseAuthorizationError(
        "The local key provider must resolve exactly one key matching the issuer-designated acceptance fingerprint",
      );
    }
    const matchingBinding = matchingBindings[0];
    if (!matchingBinding) {
      throw new MajikLicenseAuthorizationError(
        "The local key provider must resolve exactly one key matching the issuer-designated acceptance fingerprint",
      );
    }
    const localDescriptor = this.#signerDescriptorFromBinding(
      matchingBinding,
      verified.algorithmIds,
    );
    if (!sameSignerSets(
      [toExpectedSigner(localDescriptor)],
      [toExpectedSigner(issuerBoundDescriptor)],
    )) {
      throw new MajikLicenseAuthorizationError(
        "The local public-key binding does not match the issuer-designated acceptance key",
      );
    }

    const acceptedAt = options.acceptedAt ?? now;
    assertCanonicalTimestamp(acceptedAt, "acceptedAt");
    const acceptedAtMs = Date.parse(acceptedAt);
    if (acceptedAtMs > Date.parse(now)) {
      throw new MajikLicenseValidityError("Recipient acceptance timestamp must not be in the future");
    }
    const notBefore = pending.payload.validity.notBefore ?? pending.payload.validity.issuedAt;
    const acceptanceStartMs = Math.max(
      Date.parse(pending.payload.validity.issuedAt),
      Date.parse(notBefore),
    );
    if (acceptedAtMs < acceptanceStartMs) {
      throw new MajikLicenseValidityError(
        "Recipient acceptance timestamp precedes license issuance or the validity window",
      );
    }
    if (pending.payload.validity.expiresAt &&
        acceptedAtMs >= Date.parse(pending.payload.validity.expiresAt)) {
      throw new MajikLicenseValidityError("Recipient acceptance timestamp is at or after license expiry");
    }

    const canonicalPayload = this.#canonicalizer.encode(pending.payload);
    const statement: RecipientAcceptanceStatementV1 = Object.freeze({
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 1,
      purpose: "accept-license",
      licenseId: pending.payload.licenseId,
      issuerId: pending.payload.issuer.issuerId,
      issuerKeyId: pending.payload.issuer.keyId,
      payloadDigest: digestToLicenseValue(canonicalPayload),
      audience: Object.freeze([...pending.payload.audience]),
      subjectId: options.subjectId,
      subjectKeyFingerprint: fingerprint,
      requiredAlgorithms: Object.freeze([...verified.algorithmIds]),
      acceptedAt,
    });
    const statementBytes = this.#cbor.encode(
      toCborValue(statement, "recipientAcceptanceStatement"),
      MJKLIC_V1_CBOR_OPTIONS,
    );

    const appendedData = await this.#signature.appendSignature(
      toMajikSignatureEnvelopeV2Data(envelope.toJSON()),
      {
        payload: statementBytes,
        domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
        requiredAlgorithms: verified.algorithmIds,
        signerAllowlist: verified.signerAllowlist,
        timestamp: acceptedAt,
        ...(pending.payload.validity.expiresAt !== undefined
          ? { validUntil: pending.payload.validity.expiresAt }
          : {}),
        allowExperimental: this.#allowExperimental,
      },
    );

    const appended = this.#parseEnvelope(appendedData);
    if (appended.isSealed || !appended.verifyPolicyIntegrity().valid) {
      throw new MajikLicenseAuthorizationError(
        "The local signing adapter returned an invalid or sealed acceptance envelope",
      );
    }
    const existingBySigner = new Map(
      envelope.signatures.map((record) => [record.signerId, stableJson(record.toJSON())]),
    );
    for (const [signerId, serialized] of existingBySigner) {
      const returned = appended.signatures.find((record) => record.signerId === signerId);
      if (!returned || stableJson(returned.toJSON()) !== serialized) {
        throw new MajikLicenseAuthorizationError(
          "The local signing adapter changed or removed an existing envelope signature",
        );
      }
    }
    const newRecords = appended.signatures.filter((record) =>
      !existingBySigner.has(record.signerId),
    );
    const newRecord = newRecords[0];
    if (newRecords.length !== 1 || !newRecord || newRecord.signerId !== fingerprint ||
        newRecord.toJSON().timestamp !== acceptedAt ||
        newRecord.toJSON().validUntil !== pending.payload.validity.expiresAt ||
        Array.from(newRecord.algorithms).length !== verified.algorithmIds.length ||
        !sameStrings(Array.from(newRecord.algorithms), verified.algorithmIds)) {
      throw new MajikLicenseAuthorizationError(
        "The configured local signing adapter did not append exactly the requested subject's acceptance signature with the required timestamp, expiry, and algorithm set",
      );
    }
    const appendedValid = await this.#signature.verify({
      envelope: toMajikSignatureEnvelopeV2Data(appended.toJSON()),
      payload: statementBytes,
      domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
      requiredAlgorithms: verified.algorithmIds,
      expectedSigner: localDescriptor,
      allowExperimental: this.#allowExperimental,
      expectedTimestamp: acceptedAt,
      now,
    });
    if (!appendedValid) {
      throw new MajikLicenseAuthorizationError(
        "The recipient acceptance signature returned by the local adapter failed verification",
      );
    }

    return this.#factory.fromJSON({
      ...pending.document,
      proofs: {
        ...pending.document.proofs,
        signatureEnvelope: toMajikSignatureEnvelopeV2Data(appended.toJSON()),
      },
    });
  }

  #assertPayloadCurrentlyAcceptable(payload: LicensePayloadV1, now: string): void {
    const nowMs = Date.parse(now);
    const issuedAtMs = Date.parse(payload.validity.issuedAt);
    const notBefore = payload.validity.notBefore ?? payload.validity.issuedAt;
    if (nowMs < issuedAtMs || nowMs < Date.parse(notBefore)) {
      throw new MajikLicenseValidityError("License is not yet within its acceptance validity window");
    }
    if (payload.validity.expiresAt &&
        nowMs >= Date.parse(payload.validity.expiresAt)) {
      throw new MajikLicenseValidityError("An expired license cannot receive recipient acceptance");
    }
  }

  async #verifyPendingEnvelope(
    payload: LicensePayloadV1,
    envelope: MajikSignatureEnvelopeV2,
    now: string,
  ): Promise<VerifiedPendingEnvelope> {
    if (envelope.isSealed) {
      throw new MajikLicenseAuthorizationError("Recipient acceptance requires an unsealed pending envelope");
    }
    const policy = envelope.policy;
    if (!policy || policy.version !== 1 ||
        policy.signers.mode !== "allowlist" ||
        policy.algorithms.mode !== "issuer") {
      throw new MajikLicensePolicyError(
        "MJKLIC V1 pending envelope must use an issuer-authenticated allowlist and issuer-selected algorithms",
      );
    }
    if (!envelope.verifyPolicyIntegrity().valid) {
      throw new MajikLicenseAuthorizationError("V2 envelope policy integrity check failed");
    }

    let trusted: TrustedIssuerKey | undefined;
    try {
      trusted = await this.#issuerTrust.resolve(
        payload.issuer.issuerId,
        payload.issuer.keyId,
      );
    } catch (error) {
      throw new MajikLicenseTrustError(
        "Unable to resolve the issuer key from the configured trust provider",
        { cause: error },
      );
    }
    if (!trusted) {
      throw new MajikLicenseTrustError("The license issuer key is not present in the configured trust store");
    }
    if (trusted.issuerId !== payload.issuer.issuerId ||
        trusted.keyId !== payload.issuer.keyId ||
        trusted.signerId !== payload.issuer.signerId) {
      throw new MajikLicenseTrustError(
        "The issuer descriptor in the license does not match the independently trusted issuer key",
      );
    }
    if (trusted.status !== "active") {
      throw new MajikLicenseTrustError(
        "Recipient acceptance requires an active issuer trust key; retired and revoked keys are not eligible",
        { context: { status: trusted.status } },
      );
    }
    if (trusted.notBefore !== undefined) {
      assertCanonicalTimestamp(trusted.notBefore, "trustedIssuer.notBefore");
      if (Date.parse(now) < Date.parse(trusted.notBefore) ||
          Date.parse(payload.validity.issuedAt) < Date.parse(trusted.notBefore)) {
        throw new MajikLicenseTrustError("The trusted issuer key is not valid for this license issuance time");
      }
    }
    if (trusted.expiresAt !== undefined) {
      assertCanonicalTimestamp(trusted.expiresAt, "trustedIssuer.expiresAt");
      if (Date.parse(now) >= Date.parse(trusted.expiresAt) ||
          Date.parse(payload.validity.issuedAt) >= Date.parse(trusted.expiresAt)) {
        throw new MajikLicenseTrustError("The trusted issuer key has expired or was not valid at issuance time");
      }
    }
    if (policy.issuerSignerId !== trusted.signerId) {
      throw new MajikLicenseTrustError(
        "The V2 envelope issuer signer does not match the independently trusted issuer key",
      );
    }

    const trustedSignerId = trusted.signerId;
    const issuerRecords = envelope.signatures.filter((record) =>
      record.signerId === trustedSignerId,
    );
    if (issuerRecords.length !== 1) {
      throw new MajikLicenseAuthorizationError(
        "Pending envelope must contain exactly one mandatory issuer signature",
      );
    }
    const issuerRecord = issuerRecords[0];
    if (!issuerRecord) {
      throw new MajikLicenseAuthorizationError("Pending envelope is missing its mandatory issuer signature");
    }
    const algorithms = Array.from(issuerRecord.algorithms);
    const resolved = this.#signature.resolveAlgorithms({
      requested: algorithms,
      allowExperimental: this.#allowExperimental,
    });
    if (algorithms.length === 0 ||
        algorithms.length !== resolved.algorithmIds.length ||
        !sameStrings(algorithms, resolved.algorithmIds)) {
      throw new MajikLicensePolicyError(
        "Issuer signature algorithm set is empty, unsupported, duplicated, or non-canonical",
      );
    }
    const requiredAlgorithms = Object.freeze(Array.from(resolved.algorithmIds));
    if (issuerRecord.toJSON().validUntil !== payload.validity.expiresAt) {
      throw new MajikLicensePolicyError(
        "Issuer signature validUntil must exactly match payload validity.expiresAt",
      );
    }

    const trustedIssuerDescriptor = this.#signerDescriptorFromTrustedKey(
      trusted,
      requiredAlgorithms,
    );
    const descriptors = this.#createSignerAllowlist(
      payload,
      trustedIssuerDescriptor,
      requiredAlgorithms,
    );
    const expectedDescriptors = descriptors.map(toExpectedSigner);
    if (!sameSignerSets(policy.signers.allowedSigners, expectedDescriptors)) {
      throw new MajikLicensePolicyError(
        "V2 signer allowlist must contain exactly the independently trusted issuer and issuer-designated recipient keys",
      );
    }

    const canonicalPayload = this.#canonicalizer.encode(payload);
    const issuerValid = await this.#signature.verify({
      envelope: toMajikSignatureEnvelopeV2Data(envelope.toJSON()),
      payload: canonicalPayload,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms,
      expectedSigner: trustedIssuerDescriptor,
      allowExperimental: this.#allowExperimental,
      expectedTimestamp: payload.validity.issuedAt,
      now,
    });
    if (!issuerValid) {
      throw new MajikLicenseAuthorizationError("Issuer license-payload signature verification failed");
    }

    const signerSubjects = new Map<string, string>();
    const signerDescriptorsBySubject = new Map<string, SignerDescriptor>();
    for (const subject of payload.subjects) {
      const fingerprint = subject.acceptanceKeyBindingFingerprint;
      if (!fingerprint) {
        throw new MajikLicensePolicyError(
          "Every subject under an acceptance-enabled license must have a designated acceptance key",
        );
      }
      const binding = subject.keyBindings?.find((candidate) =>
        candidate.fingerprint === fingerprint,
      );
      if (!binding) {
        throw new MajikLicensePolicyError(
          "A designated subject acceptance-key binding is missing from the issuer-signed payload",
        );
      }
      const descriptor = this.#signerDescriptorFromBinding(binding, requiredAlgorithms);
      if (signerSubjects.has(descriptor.signerId) ||
          descriptor.signerId === trustedIssuerDescriptor.signerId) {
        throw new MajikLicensePolicyError(
          "Issuer and recipient acceptance signer fingerprints must be unique",
        );
      }
      signerSubjects.set(descriptor.signerId, subject.subjectId);
      signerDescriptorsBySubject.set(subject.subjectId, descriptor);
    }

    const acceptedSubjectIds = new Set<string>();
    for (const record of envelope.signatures) {
      if (record.signerId === trustedIssuerDescriptor.signerId) continue;
      const subjectId = signerSubjects.get(record.signerId);
      if (!subjectId || acceptedSubjectIds.has(subjectId)) {
        throw new MajikLicensePolicyError(
          "Envelope contains an unexpected or duplicate recipient acceptance signer",
        );
      }
      const descriptor = signerDescriptorsBySubject.get(subjectId);
      if (!descriptor) {
        throw new MajikLicensePolicyError("Recipient acceptance signer descriptor is missing");
      }
      const recordJson = record.toJSON();
      if (typeof recordJson.timestamp !== "string") {
        throw new MajikLicenseInputError("Recipient acceptance signature timestamp is missing");
      }
      assertCanonicalTimestamp(recordJson.timestamp, "recipientAcceptance.timestamp");
      if (recordJson.validUntil !== payload.validity.expiresAt) {
        throw new MajikLicensePolicyError(
          "Recipient acceptance validUntil must exactly match payload validity.expiresAt",
        );
      }
      const statement = this.#createAcceptanceStatement(
        payload,
        subjectId,
        descriptor.signerId,
        requiredAlgorithms,
        recordJson.timestamp,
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
        expectedTimestamp: recordJson.timestamp,
        now,
      });
      if (!valid) {
        throw new MajikLicenseAuthorizationError(
          "Recipient acceptance signature verification failed for subject " + subjectId,
        );
      }
      acceptedSubjectIds.add(subjectId);
    }
    if (envelope.signatures.length !== acceptedSubjectIds.size + 1) {
      throw new MajikLicensePolicyError("Envelope contains an unexpected number of signer records");
    }

    return Object.freeze({
      algorithmIds: requiredAlgorithms,
      signerAllowlist: descriptors,
      signerDescriptorsBySubject,
      acceptedSubjectIds,
    });
  }

  #createSignerAllowlist(
    payload: LicensePayloadV1,
    issuerDescriptor: SignerDescriptor,
    algorithmIds: readonly string[],
  ): readonly SignerDescriptor[] {
    const descriptors: SignerDescriptor[] = [issuerDescriptor];
    if (payload.acceptancePolicy.mode !== "none") {
      for (const subject of payload.subjects) {
        const fingerprint = subject.acceptanceKeyBindingFingerprint;
        if (!fingerprint) {
          throw new MajikLicensePolicyError(
            "Subject " + subject.subjectId + " has no designated acceptance-key binding",
          );
        }
        const binding = subject.keyBindings?.find((candidate) =>
          candidate.fingerprint === fingerprint,
        );
        if (!binding) {
          throw new MajikLicensePolicyError(
            "Subject " + subject.subjectId + " acceptance-key binding is missing",
          );
        }
        descriptors.push(this.#signerDescriptorFromBinding(binding, algorithmIds));
      }
    }
    if (new Set(descriptors.map((item) => item.signerId)).size !== descriptors.length) {
      throw new MajikLicensePolicyError(
        "Issuer and recipient acceptance signer fingerprints must be unique",
      );
    }
    return Object.freeze(descriptors);
  }

  #signerDescriptorFromTrustedKey(
    trusted: TrustedIssuerKey,
    algorithmIds: readonly string[],
  ): SignerDescriptor {
    if (!Array.isArray(trusted.keys)) {
      throw new MajikLicenseTrustError("Trusted issuer key must contain a public-key descriptor array");
    }
    const keys: readonly PublicKeyDescriptor[] = Array.from(trusted.keys);
    const selected: PublicKeyDescriptor[] = [];
    for (const algorithmId of algorithmIds) {
      const matches = keys.filter((key) => key.algorithmId === algorithmId);
      const matchingKey = matches[0];
      if (matches.length !== 1 || !matchingKey) {
        throw new MajikLicenseTrustError(
          "The trusted issuer descriptor must contain exactly one public key for algorithm " + algorithmId,
        );
      }
      selected.push(matchingKey);
    }
    if (selected.some((key) => key.keyId !== key.algorithmId || key.encoding !== "base64url")) {
      throw new MajikLicenseTrustError("Trusted issuer public-key descriptors are not canonical");
    }
    for (const key of selected) {
      base64UrlToBase64(key.publicKey, "trusted issuer public key");
    }
    return Object.freeze({
      signerId: trusted.signerId,
      keys: Object.freeze(selected.map((key) => Object.freeze({ ...key }))),
    });
  }

  #signerDescriptorFromBinding(
    binding: SubjectKeyBinding,
    algorithmIds: readonly string[],
  ): SignerDescriptor {
    const keys = Array.from(binding.keys);
    if (!sameStrings(keys.map((key) => key.algorithmId), algorithmIds) ||
        keys.length !== algorithmIds.length ||
        keys.some((key) => key.keyId !== key.algorithmId || key.encoding !== "base64url")) {
      throw new MajikLicensePolicyError(
        "Subject acceptance-key binding must contain exactly the issuer-selected public-key algorithm set",
        { context: { fingerprint: binding.fingerprint, requiredAlgorithms: algorithmIds.join(",") } },
      );
    }
    for (const key of keys) {
      base64UrlToBase64(key.publicKey, "subject " + binding.fingerprint + " public key");
    }
    return Object.freeze({
      signerId: binding.fingerprint,
      keys: Object.freeze(keys.map((key) => Object.freeze({ ...key }))),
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
    return Object.freeze({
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
    });
  }

  #parseEnvelope(input: MajikSignatureEnvelopeV2Data): MajikSignatureEnvelopeV2 {
    try {
      return MajikSignatureEnvelopeV2.fromJSON(input);
    } catch (error) {
      throw new MajikLicenseInputError("Invalid Majik Signature V2 envelope in recipient acceptance operation", {
        cause: error,
      });
    }
  }
}
