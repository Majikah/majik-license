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
import type { LicensePayloadV1 } from "../core/types/payload.js";
import type {
  MajikLicenseFinalizationStatementV1,
  MajikSignatureEnvelopeV2Data,
  RecipientAcceptanceStatementV1,
} from "../core/types/proofs.js";
import type { SignerDescriptor, SubjectKeyBinding } from "../core/types/key.js";
import type { SubjectId } from "../core/types/common.js";
import type { MajikLicenseFactory } from "../factory/majik-license-factory.js";
import { DeterministicCborV1PayloadCanonicalizer } from "../protocol/v1/canonical.js";
import {
  MJKLIC_V1_ACCEPTANCE_DOMAIN,
  MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
} from "../protocol/v1/canonical.js";
import { MajikSignatureV2CborWireCodec } from "../adapters/majik-signature/v2-cbor-wire-codec.js";
import type { MajikSignatureAdapter } from "../adapters/majik-signature/types.js";
import { toMajikKeyIds } from "../adapters/majik-signature/key-ids.js";
import { toMajikSignatureEnvelopeV2Data } from "../adapters/majik-signature/sdk-data.js";
import { assertPlainRecord } from "../core/validation/guards.js";
import type {
  GeneratedRecipientKeyIssueResult,
  RecipientKeyProvisioningOutput,
} from "../provisioning/types.js";
import type {
  IssueWithGeneratedRecipientKeyOptions,
  MajikLicenseIssuerPort,
} from "./types.js";

const FINALIZATION_STATEMENT_VERSION = Object.freeze({
  protocolVersion: 1 as const,
  payloadSchemaVersion: 1 as const,
  containerVersion: 1 as const,
});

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
    throw new MajikLicenseInputError(`${field} must be canonical unpadded Base64url`);
  }
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch (error) {
    throw new MajikLicenseInputError(`${field} is not valid Base64url`, { cause: error });
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (bytesToBase64Url(bytes) !== value) {
    throw new MajikLicenseInputError(`${field} must use canonical unpadded Base64url`);
  }
  return bytesToBase64(bytes);
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    const encoded = JSON.stringify(value);
    return encoded === undefined ? "undefined" : encoded;
  }
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  const record = assertPlainRecord(value, "stable JSON value");
  return `{${Object.keys(record).sort().map((key) =>
    `${JSON.stringify(key)}:${stableJson(record[key])}`,
  ).join(",")}}`;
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
      throw new MajikLicenseInputError(`Signer ${descriptor.signerId} has a non-canonical public-key descriptor`);
    }
    return Object.freeze({
      id,
      publicKey: base64UrlToBase64(key.publicKey, `signer ${descriptor.signerId} public key`),
    });
  });
  return Object.freeze({
    signerId: descriptor.signerId,
    keys: Object.freeze(keys.sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
  });
}

function digestToLicenseValue(bytes: Uint8Array): { algorithm: string; value: string } {
  const digest = MajikHash.digest(bytes).toJSON();
  return Object.freeze({
    algorithm: digest.alg.replace(/^hash:/, ""),
    value: digest.hash,
  });
}

export interface MajikLicenseIssuerV1ServiceOptions {
  readonly issuerId: string;
  readonly issuerKeyId: string;
  readonly signingKey: MajikKey;
  readonly factory: MajikLicenseFactory;
  readonly cbor: DeterministicCborCodec;
  readonly signatureAdapter: MajikSignatureAdapter;
  /** Required constructor-level policy before any experimental algorithm is accepted during finalization. */
  readonly allowExperimental?: boolean;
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
    Object.freeze(this);
  }

  async issue(draft: MajikLicenseDraft, options: IssueOptions = {}): Promise<MajikLicense> {
    if (!(draft instanceof MajikLicenseDraft)) {
      throw new MajikLicenseInputError("issue requires a MajikLicenseDraft created by the factory");
    }
    const algorithmIds = this.#resolveAlgorithms(options);
    return this.#issueWithAlgorithms(draft, algorithmIds, options.signaturePolicy?.allowExperimental === true);
  }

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
      if (subject.keyBindings?.some((binding) =>
        binding.fingerprint === generated.publicKeyBinding.fingerprint,
      )) {
        throw new MajikLicensePolicyError(
          "Generated recipient key fingerprint already exists in the draft",
        );
      }
      const updatedSubject = {
        ...subject,
        keyBindings: [...(subject.keyBindings ?? []), generated.publicKeyBinding],
      };
      const updatedDraft = MajikLicenseDraft.create({
        ...draft.payload,
        subjects: [updatedSubject],
      });
      const license = await this.#issueWithAlgorithms(
        updatedDraft,
        algorithmIds,
        options.signaturePolicy?.allowExperimental === true,
      );
      if (!license.isFinalized) {
        throw new MajikLicensePolicyError(
          "Generated-recipient-key issuance must finalize immediately under acceptance mode none",
        );
      }
      return Object.freeze({
        license,
        publicKeyBinding: generated.publicKeyBinding,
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
    if (stableJson(currentPending.payload) !== stableJson(recipientResponse.payload)) {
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
      currentEnvelope.signatures.map((record) => [record.signerId, stableJson(record.toJSON())]),
    );
    const newRecords = responseEnvelope.signatures.filter((record) => {
      const existing = currentBySigner.get(record.signerId);
      if (existing !== undefined) {
        if (existing !== stableJson(record.toJSON())) {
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

  async finalize(pending: MajikLicense): Promise<MajikLicense> {
    if (!(pending instanceof MajikLicense)) {
      throw new MajikLicenseInputError("finalize requires a parsed MajikLicense document");
    }
    if (pending.isFinalized) {
      throw new MajikLicenseAuthorizationError("License is already finalized");
    }
    return this.#finalizePending(pending.payload, this.#parseEnvelope(
      pending.document.proofs.signatureEnvelope,
    ));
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
    if (algorithms.length === 0 || new Set(algorithms).size !== algorithms.length) {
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
    });
    if (payload.acceptancePolicy.mode === "none") {
      return this.#finalizePending(payload, this.#parseEnvelope(
        pending.document.proofs.signatureEnvelope,
      ));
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
    if (new Set(descriptors.map((item) => item.signerId)).size !== descriptors.length) {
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
        publicKey: bytesToBase64Url(key.getPublicKey(keyId)),
      }))),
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
      base64UrlToBase64(key.publicKey, `subject ${binding.fingerprint} public key`);
    }
    return Object.freeze({
      signerId: binding.fingerprint,
      keys: Object.freeze(keys.map((key) => Object.freeze({ ...key }))),
    });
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
        typeof material.recoveryProfileId !== "string" || material.recoveryProfileId.length === 0 ||
        typeof material.takeMnemonic !== "function" ||
        typeof material.dispose !== "function" ||
        material.keyFingerprint !== output.publicKeyBinding.fingerprint) {
      throw new MajikLicenseConfigurationError(
        "Recipient recovery handle and public key binding must expose matching identities",
      );
    }
    this.#signerDescriptorFromBinding(output.publicKeyBinding, algorithms);
  }
}
