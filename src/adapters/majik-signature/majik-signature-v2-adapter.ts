import { MajikKey, type KeyId } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  MajikSignatureEnvelopeV2,
  MajikSignatureRecordV2,
  resolveSignatureAlgorithms,
  type ExpectedSignerV2,
} from "@majikah/majik-signature";
import {
  MajikLicenseConfigurationError,
  MajikLicenseCryptoError,
  MajikLicenseError,
  MajikLicenseInputError,
  MajikLicensePolicyError,
} from "../../core/errors/index.js";
import {
  assertCanonicalTimestamp,
  assertDenseArray,
  assertExactKeys,
  assertPlainRecord,
  assertString,
  isJsonObjectValue,
} from "../../core/validation/guards.js";
import { MJKLIC_V1_CBOR_OPTIONS, type DeterministicCborCodec } from "../../core/cbor/types.js";
import { toCborValue } from "../../core/cbor/value.js";
import {
  MJKLIC_V1_FINALIZATION_DOMAIN,
} from "../../protocol/v1/canonical.js";
import type {
  MajikLicenseFinalizationStatementV1,
  MajikSignatureEnvelopeV2Data,
} from "../../core/types/proofs.js";
import type { JsonObject } from "../../core/types/common.js";
import { toMajikSignatureEnvelopeV2Data, toMajikSignatureRecordJsonObject } from "./sdk-data.js";
import type { SignerDescriptor } from "../../core/types/key.js";
import { decodeBase64UrlToBase64, encodeBase64 } from "../../core/utils/encoding.js";
import { equalSignerSets } from "../../core/utils/signers.js";
import type {
  MajikSignatureAdapter,
  MajikSignatureSealResult,
  MajikSignatureSignRequest,
  MajikSignatureVerifyRequest,
  MajikSignatureDetachedSignRequest,
  MajikSignatureDetachedVerifyRequest,
  ResolveSignatureAlgorithmsRequest,
  ResolvedSignatureAlgorithms,
} from "./types.js";

const FINALIZATION_STATEMENT_KEYS = Object.freeze([
  "protocolVersion",
  "payloadSchemaVersion",
  "containerVersion",
  "licenseId",
  "issuerId",
  "payloadDigest",
  "sealedEnvelopeDigest",
  "sealHash",
  "sealTimestamp",
  "sealedBy",
  "requiredAlgorithms",
  "finalizedAt",
] as const);

const DIGEST_HEX_LENGTHS: Readonly<Record<string, number>> = Object.freeze({
  "sha-256": 64,
  "sha-384": 96,
  "sha-512": 128,
  "sha3-256": 64,
  "sha3-512": 128,
});

const base64UrlToBase64 = decodeBase64UrlToBase64;

function joinDomainAndPayload(domain: string, payload: Uint8Array): Uint8Array {
  assertString(domain, "domain", 256);
  if (!domain.endsWith("\0")) {
    throw new MajikLicenseInputError("MJKLIC signing domains must end with a NUL separator");
  }
  if (!(payload instanceof Uint8Array)) {
    throw new MajikLicenseInputError("Signature payload must be a Uint8Array");
  }
  const prefix = new TextEncoder().encode(domain);
  const result = new Uint8Array(prefix.byteLength + payload.byteLength);
  result.set(prefix, 0);
  result.set(payload, prefix.byteLength);
  return result;
}

function normalizeAlgorithms(
  requested: readonly string[] | undefined,
  allowExperimental: boolean,
): readonly KeyId[] {
  const input = requested ?? DEFAULT_SIGNATURE_ALGORITHMS;
  assertDenseArray<string>(input, "requiredAlgorithms", 32, 1);
  const copy = Array.from(input);
  let handlers: ReturnType<typeof resolveSignatureAlgorithms>;
  try {
    handlers = resolveSignatureAlgorithms(copy);
  } catch (error) {
    throw new MajikLicensePolicyError(
      "The requested signature algorithm set is not supported by the installed Majik Signature registry",
      { cause: error },
    );
  }
  const experimental = handlers.filter((handler) => handler.status === "experimental");
  if (experimental.length > 0 && !allowExperimental) {
    throw new MajikLicensePolicyError(
      "Experimental signature algorithms require explicit issuer opt-in",
      { context: { algorithms: experimental.map((handler) => handler.keyId).join(",") } },
    );
  }
  return Object.freeze(handlers.map((handler) => handler.keyId));
}

function signerDescriptorsToExpected(
  input: readonly SignerDescriptor[],
  algorithmIds: readonly KeyId[],
): readonly ExpectedSignerV2[] {
  assertDenseArray<SignerDescriptor>(input, "signerAllowlist", 256, 1);
  const descriptors = Array.from(input);
  const seenSigners = new Set<string>();
  const expected: ExpectedSignerV2[] = descriptors.map((candidate, index) => {
    const signer = assertPlainRecord(candidate, `signerAllowlist[${index}]`);
    assertExactKeys(signer, ["signerId", "keys"], `signerAllowlist[${index}]`);
    assertString(signer.signerId, `signerAllowlist[${index}].signerId`, 256);
    if (seenSigners.has(signer.signerId)) {
      throw new MajikLicenseInputError("Signer allowlist contains a duplicate signer ID");
    }
    seenSigners.add(signer.signerId);
    if (!Array.isArray(signer.keys)) {
      throw new MajikLicenseInputError(`signerAllowlist[${index}].keys must be an array`);
    }
    assertDenseArray<unknown>(signer.keys, `signerAllowlist[${index}].keys`, 32, 1);
    const keys: unknown[] = Array.from(signer.keys);
    const seenKeyIds = new Set<string>();
    const seenAlgorithms = new Set<string>();
    const normalizedKeys = keys.map((keyInput, keyIndex) => {
      const key = assertPlainRecord(keyInput, `signerAllowlist[${index}].keys[${keyIndex}]`);
      assertExactKeys(
        key,
        ["keyId", "algorithmId", "encoding", "publicKey"],
        `signerAllowlist[${index}].keys[${keyIndex}]`,
      );
      assertString(key.keyId, `signerAllowlist[${index}].keys[${keyIndex}].keyId`, 256);
      assertString(key.algorithmId, `signerAllowlist[${index}].keys[${keyIndex}].algorithmId`, 128);
      if (key.encoding !== "base64url") {
        throw new MajikLicenseInputError("Signer public-key descriptors must use Base64url encoding");
      }
      if (key.keyId !== key.algorithmId) {
        throw new MajikLicenseInputError(
          "Signer descriptor keyId and algorithmId must identify the same registered key",
        );
      }
      if (seenKeyIds.has(key.keyId) || seenAlgorithms.has(key.algorithmId)) {
        throw new MajikLicenseInputError("Signer descriptor contains duplicate key IDs or algorithms");
      }
      seenKeyIds.add(key.keyId);
      seenAlgorithms.add(key.algorithmId);
      const algorithmId = algorithmIds.find((candidateId) => candidateId === key.algorithmId);
      if (!algorithmId) {
        throw new MajikLicensePolicyError(
          `Signer descriptor algorithm ${key.algorithmId} is not part of the required set`,
        );
      }
      return {
        id: algorithmId,
        publicKey: base64UrlToBase64(key.publicKey, `signerAllowlist[${index}].keys[${keyIndex}].publicKey`),
      };
    });
    const actualAlgorithms = [...seenAlgorithms].sort();
    const required = [...algorithmIds].sort();
    if (
      actualAlgorithms.length !== required.length ||
      actualAlgorithms.some((id, keyIndex) => id !== required[keyIndex])
    ) {
      throw new MajikLicensePolicyError(
        `Signer ${signer.signerId} does not expose the complete exact issuer-required algorithm set`,
        { context: { requiredAlgorithms: required.join(","), suppliedAlgorithms: actualAlgorithms.join(",") } },
      );
    }
    normalizedKeys.sort((left, right) => left.id.localeCompare(right.id));
    const normalizedSigner: ExpectedSignerV2 = Object.freeze({
      signerId: signer.signerId,
      keys: Object.freeze(normalizedKeys),
    });
    return normalizedSigner;
  });
  expected.sort((left, right) => left.signerId.localeCompare(right.signerId));
  return Object.freeze(expected);
}

function expectedSignerForKey(
  key: MajikKey,
  algorithmIds: readonly KeyId[],
): ExpectedSignerV2 {
  // Do not use Majik Signature's convenience helper here: it assumes the
  // default Hybrid Standard keys exist even for an explicitly selected profile.
  const handlers = resolveSignatureAlgorithms(algorithmIds);
  return Object.freeze({
    signerId: key.fingerprint,
    keys: Object.freeze(handlers.map((handler) => Object.freeze({
      id: handler.keyId,
      publicKey: encodeBase64(key.getPublicKey(handler.keyId)),
    }))),
  });
}

function validateDigest(value: unknown, field: string): void {
  const digest = assertPlainRecord(value, field);
  assertExactKeys(digest, ["algorithm", "value"], field);
  assertString(digest.algorithm, `${field}.algorithm`, 32);
  assertString(digest.value, `${field}.value`, 128);
  const expectedLength = DIGEST_HEX_LENGTHS[digest.algorithm];
  if (
    expectedLength === undefined ||
    digest.value.length !== expectedLength ||
    !/^[0-9a-f]+$/.test(digest.value)
  ) {
    throw new MajikLicenseInputError(`${field} must be a supported lowercase hexadecimal digest`);
  }
}

function validateFinalizationStatement(
  statement: MajikLicenseFinalizationStatementV1,
  requiredAlgorithms: readonly KeyId[],
): void {
  const record = assertPlainRecord(statement, "finalizationStatement");
  assertExactKeys(record, FINALIZATION_STATEMENT_KEYS, "finalizationStatement");
  if (
    record.protocolVersion !== 1 ||
    record.payloadSchemaVersion !== 1 ||
    record.containerVersion !== 1
  ) {
    throw new MajikLicenseInputError("Finalization statement must identify MJKLIC V1");
  }
  assertString(record.licenseId, "finalizationStatement.licenseId", 256);
  assertString(record.issuerId, "finalizationStatement.issuerId", 256);
  validateDigest(record.payloadDigest, "finalizationStatement.payloadDigest");
  validateDigest(record.sealedEnvelopeDigest, "finalizationStatement.sealedEnvelopeDigest");
  validateDigest(record.sealHash, "finalizationStatement.sealHash");
  assertCanonicalTimestamp(record.sealTimestamp, "finalizationStatement.sealTimestamp");
  assertString(record.sealedBy, "finalizationStatement.sealedBy", 256);
  assertCanonicalTimestamp(record.finalizedAt, "finalizationStatement.finalizedAt");
  if (!Array.isArray(record.requiredAlgorithms)) {
    throw new MajikLicenseInputError("finalizationStatement.requiredAlgorithms must be an array");
  }
  const supplied: unknown[] = Array.from(record.requiredAlgorithms);
  assertDenseArray<string>(supplied, "finalizationStatement.requiredAlgorithms", 32, 1);
  const expected = [...requiredAlgorithms];
  if (
    supplied.length !== expected.length ||
    supplied.some((id, index) => id !== expected[index])
  ) {
    throw new MajikLicensePolicyError(
      "Finalization statement algorithm set does not match the issuer-required set",
    );
  }
}

/** Options for the concrete Majik Signature V2 adapter. */
export interface MajikSignatureV2AdapterOptions {
  /** The single local identity represented by this adapter instance. */
  /** Omit for a public-key-only verification adapter. */
  readonly signingKey?: MajikKey;
  /** The same strict deterministic-CBOR codec used by the MJKLIC V1 SDK. */
  readonly cbor: DeterministicCborCodec;
}

/**
 * Concrete MJKLIC adapter over Majik Signature V2.
 *
 * One instance is bound to one local MajikKey identity. It creates or appends
 * one purpose-specific V2 record, verifies a selected signer record, seals an
 * envelope, and signs the detached MJKLIC finalization statement.
 */
export class MajikSignatureV2Adapter implements MajikSignatureAdapter {
  readonly #key?: MajikKey;
  readonly #cbor: DeterministicCborCodec;

  /** Options for a Majik Signature V2 adapter; omit signingKey to create a public-key-only verification adapter. */
  constructor(options: MajikSignatureV2AdapterOptions) {
    if (!options || (options.signingKey !== undefined && !(options.signingKey instanceof MajikKey))) {
      throw new MajikLicenseConfigurationError(
        "MajikSignatureV2Adapter signingKey must be a MajikKey when supplied",
      );
    }
    if (!options.cbor || typeof options.cbor.encode !== "function") {
      throw new MajikLicenseConfigurationError(
        "MajikSignatureV2Adapter requires the strict deterministic-CBOR codec",
      );
    }
    this.#key = options.signingKey;
    this.#cbor = options.cbor;
    Object.freeze(this);
  }

  /** Resolve and validate the exact required algorithm set against the installed Majik Signature registry. */
  resolveAlgorithms(
    request: ResolveSignatureAlgorithmsRequest,
  ): ResolvedSignatureAlgorithms {
    const algorithmIds = normalizeAlgorithms(
      request?.requested,
      request?.allowExperimental === true,
    );
    if (this.#key && !this.#key.hasKeys(algorithmIds)) {
      throw new MajikLicensePolicyError(
        "The signing MajikKey does not contain the complete requested algorithm set",
        { context: { requiredAlgorithms: algorithmIds.join(",") } },
      );
    }
    const isDefault =
      algorithmIds.length === DEFAULT_SIGNATURE_ALGORITHMS.length &&
      algorithmIds.every((id, index) => id === DEFAULT_SIGNATURE_ALGORITHMS[index]);
    return Object.freeze({
      algorithmIds,
      ...(isDefault ? { profileName: "Hybrid Standard" } : {}),
    });
  }

  /** Create the issuer's initial V2 signature envelope and sign the canonical, domain-separated license payload. */
  async sign(
    request: MajikSignatureSignRequest,
  ): Promise<MajikSignatureEnvelopeV2Data> {
    const signingKey = this.#requireSigningKey();
    const { algorithmIds, content, allowedSigners, validUntil, timestamp } =
      this.#prepareSignRequest(request);
    if (signingKey.isLocked) {
      throw new MajikLicenseCryptoError("The issuer MajikKey is locked");
    }
    const ownSigner = expectedSignerForKey(signingKey, algorithmIds);
    const ownDescriptor = allowedSigners.find(
      (signer) => signer.signerId === signingKey.fingerprint,
    );
    if (!ownDescriptor || !equalSignerSets([ownDescriptor], [ownSigner])) {
      throw new MajikLicensePolicyError(
        "The issuer's exact public-key descriptor must appear in the signer allowlist",
      );
    }

    try {
      const unsigned = MajikSignatureEnvelopeV2.empty().withPolicy(
        {
          signers: { mode: "allowlist", allowedSigners },
          algorithms: { mode: "issuer" },
        },
        signingKey.fingerprint,
      );
      const policyHash = unsigned.createPolicyHash(algorithmIds);
      const signature = await MajikSignatureRecordV2.sign(content, signingKey, {
        algorithms: algorithmIds,
        timestamp,
        validUntil,
        policyHash,
      });
      return toMajikSignatureEnvelopeV2Data(unsigned.withSignature(signature).toJSON());
    } catch (error) {
      if (error instanceof MajikLicenseError) throw error;
      throw new MajikLicenseCryptoError(
        "Unable to create the issuer's MJKLIC V1 signature envelope",
        { cause: error },
      );
    } finally {
      content.fill(0);
    }
  }

  /** Append one authorized signer record to an unsealed envelope without changing existing signatures. */
  async appendSignature(
    envelope: MajikSignatureEnvelopeV2Data,
    request: MajikSignatureSignRequest,
  ): Promise<MajikSignatureEnvelopeV2Data> {
    const signingKey = this.#requireSigningKey();
    const { algorithmIds, content, allowedSigners, validUntil, timestamp } =
      this.#prepareSignRequest(request);
    if (signingKey.isLocked) {
      throw new MajikLicenseCryptoError("The signing MajikKey is locked");
    }

    try {
      const current = MajikSignatureEnvelopeV2.fromJSON(envelope);
      if (current.isSealed) {
        throw new MajikLicensePolicyError("Cannot append a signature to a sealed MJKLIC envelope");
      }
      const policy = current.policy;
      if (
        !policy ||
        policy.version !== 1 ||
        policy.signers.mode !== "allowlist" ||
        policy.algorithms.mode !== "issuer"
      ) {
        throw new MajikLicensePolicyError(
          "MJKLIC V1 requires an issuer-authenticated V2 allowlist/issuer-algorithm policy",
        );
      }
      if (!equalSignerSets(policy.signers.allowedSigners, allowedSigners)) {
        throw new MajikLicensePolicyError(
          "The supplied signer allowlist does not match the issuer-authenticated envelope policy",
        );
      }
      if (policy.issuerSignerId === signingKey.fingerprint) {
        throw new MajikLicensePolicyError(
          "The issuer record cannot be appended or replaced as a recipient signature",
        );
      }

      const ownSigner = expectedSignerForKey(signingKey, algorithmIds);
      const ownDescriptor = policy.signers.allowedSigners.find(
        (signer) => signer.signerId === signingKey.fingerprint,
      );
      if (!ownDescriptor || !equalSignerSets([ownDescriptor], [ownSigner])) {
        throw new MajikLicensePolicyError(
          "The local signer is not the exact issuer-authorized signer/key descriptor",
        );
      }
      current.assertPolicyAllows(
        signingKey.fingerprint,
        ownSigner.keys,
        algorithmIds,
      );

      const issuerRecord = current.signatures.find(
        (entry) => entry.signerId === policy.issuerSignerId,
      );
      if (!issuerRecord) {
        throw new MajikLicensePolicyError("The issuer signature is missing from the V2 envelope");
      }
      if (issuerRecord.toJSON().validUntil !== validUntil) {
        throw new MajikLicensePolicyError(
          "Recipient signature validUntil must exactly match the issuer signature",
        );
      }

      const signature = await MajikSignatureRecordV2.sign(content, signingKey, {
        algorithms: algorithmIds,
        timestamp,
        validUntil,
      });
      return toMajikSignatureEnvelopeV2Data(current.withSignature(signature).toJSON());
    } catch (error) {
      if (error instanceof MajikLicenseError) throw error;
      throw new MajikLicenseCryptoError(
        "Unable to append the local signer to the MJKLIC V1 envelope",
        { cause: error },
      );
    } finally {
      content.fill(0);
    }
  }

  /** Verify one purpose-specific envelope signature against an independently supplied expected signer descriptor. */
  async verify(request: MajikSignatureVerifyRequest): Promise<boolean> {
    try {
      const algorithmIds = normalizeAlgorithms(request.requiredAlgorithms, request.allowExperimental === true);
      const [expectedSigner] = signerDescriptorsToExpected(
        [request.expectedSigner],
        algorithmIds,
      );
      if (!expectedSigner) return false;
      const content = joinDomainAndPayload(request.domain, request.payload);
      const envelope = MajikSignatureEnvelopeV2.fromJSON(request.envelope);
      const policy = envelope.policy;
      if (
        !policy ||
        policy.version !== 1 ||
        policy.signers.mode !== "allowlist" ||
        policy.algorithms.mode !== "issuer"
      ) {
        return false;
      }
      if (!envelope.verifyPolicyIntegrity().valid) return false;
      const allowed = policy.signers.allowedSigners.find(
        (signer) => signer.signerId === expectedSigner.signerId,
      );
      // Verification keys come from independently configured trust, not from
      // the untrusted signature record embedded in the license.
      if (!allowed || !equalSignerSets([allowed], [expectedSigner])) return false;

      const record = envelope.signatures.find(
        (signature) => signature.signerId === expectedSigner.signerId,
      );
      const issuerRecord = envelope.signatures.find(
        (signature) => signature.signerId === policy.issuerSignerId,
      );
      if (!record || !issuerRecord) return false;

      const actualAlgorithms = [...record.algorithms].sort();
      const issuerAlgorithms = [...issuerRecord.algorithms].sort();
      const required = [...algorithmIds].sort();
      if (
        actualAlgorithms.length !== required.length ||
        actualAlgorithms.some((id, index) => id !== required[index]) ||
        issuerAlgorithms.length !== required.length ||
        issuerAlgorithms.some((id, index) => id !== required[index]) ||
        record.toJSON().validUntil !== issuerRecord.toJSON().validUntil
      ) {
        return false;
      }
      if (
        request.expectedTimestamp !== undefined &&
        record.toJSON().timestamp !== request.expectedTimestamp
      ) {
        return false;
      }
      // Record verification is intentionally separate from envelope-seal verification.
      // Call verifySeal() explicitly when validating a finalized envelope.

      let now: Date | undefined;
      if (request.now !== undefined) {
        assertCanonicalTimestamp(request.now, "now");
        now = new Date(request.now);
      }
      const result = await MajikSignatureRecordV2.verify(
        content,
        record,
        expectedSigner,
        { requiredAlgorithms: algorithmIds, ...(now ? { now } : {}) },
      );
      return result.valid;
    } catch {
      return false;
    }
  }


  /** Verify a detached V2 signature record such as an enrollment, session, device, or finalization proof. */
  async verifyDetached(request: MajikSignatureDetachedVerifyRequest): Promise<boolean> {
    let content: Uint8Array | undefined;
    try {
      const algorithmIds = normalizeAlgorithms(
        request.requiredAlgorithms,
        request.allowExperimental === true,
      );
      const [expectedSigner] = signerDescriptorsToExpected(
        [request.expectedSigner],
        algorithmIds,
      );
      if (!expectedSigner) return false;

      const record = MajikSignatureRecordV2.fromJSON(request.record);
      if (record.signerId !== expectedSigner.signerId) return false;
      const actualAlgorithms = [...record.algorithms].sort();
      const requiredAlgorithms = [...algorithmIds].sort();
      if (
        actualAlgorithms.length !== requiredAlgorithms.length ||
        actualAlgorithms.some((algorithm, index) => algorithm !== requiredAlgorithms[index])
      ) {
        return false;
      }
      const recordJson = record.toJSON();
      if (
        recordJson.timestamp !== request.expectedTimestamp ||
        recordJson.validUntil !== request.expectedValidUntil
      ) {
        return false;
      }

      content = joinDomainAndPayload(request.domain, request.payload);
      let now: Date | undefined;
      if (request.now !== undefined) {
        assertCanonicalTimestamp(request.now, "now");
        now = new Date(request.now);
      }
      const result = await MajikSignatureRecordV2.verify(
        content,
        record,
        expectedSigner,
        { requiredAlgorithms: algorithmIds, ...(now ? { now } : {}) },
      );
      return result.valid;
    } catch {
      return false;
    } finally {
      content?.fill(0);
    }
  }

  /** Seal the completed signature envelope using the bound issuer identity. */
  async seal(
    envelope: MajikSignatureEnvelopeV2Data,
    signerId: string,
  ): Promise<MajikSignatureSealResult> {
    assertString(signerId, "signerId", 256);
    const signingKey = this.#requireSigningKey();
    if (signerId !== signingKey.fingerprint) {
      throw new MajikLicensePolicyError("Only the bound issuer MajikKey may seal this envelope");
    }
    try {
      const current = MajikSignatureEnvelopeV2.fromJSON(envelope);
      if (!current.policy || current.policy.issuerSignerId !== signerId) {
        throw new MajikLicensePolicyError("Envelope policy issuer does not match the local sealing key");
      }
      if (!current.signatures.some((entry) => entry.signerId === signerId)) {
        throw new MajikLicensePolicyError("The issuer must sign the envelope before sealing it");
      }
      const sealed = current.withSeal(signerId);
      const envelopeData = toMajikSignatureEnvelopeV2Data(sealed.toJSON());
      const seal = envelopeData.seal;
      if (seal === undefined || !isJsonObjectValue(seal)) {
        throw new MajikLicenseCryptoError("Majik Signature V2 did not return a complete envelope seal");
      }
      const hash = seal.hash;
      if (hash === undefined || !isJsonObjectValue(hash)) {
        throw new MajikLicenseCryptoError("Majik Signature V2 did not return a complete envelope seal");
      }
      const sealHash = hash.hash;
      const sealTimestamp = seal.timestamp;
      const sealedBy = seal.sealedBy;
      if (
        typeof sealHash !== "string" ||
        typeof sealTimestamp !== "string" ||
        typeof sealedBy !== "string"
      ) {
        throw new MajikLicenseCryptoError("Majik Signature V2 did not return a complete envelope seal");
      }
      return Object.freeze({
        envelope: envelopeData,
        sealHash,
        sealTimestamp,
        sealedBy,
      });
    } catch (error) {
      if (error instanceof MajikLicenseError) throw error;
      throw new MajikLicenseCryptoError("Unable to seal the MJKLIC V1 signature envelope", { cause: error });
    }
  }

  /** Check the integrity seal on a V2 signature envelope. */
  async verifySeal(envelope: MajikSignatureEnvelopeV2Data): Promise<boolean> {
    try {
      const parsed = MajikSignatureEnvelopeV2.fromJSON(envelope);
      return parsed.isSealed && parsed.verifySeal().valid;
    } catch {
      return false;
    }
  }

  /** Sign a detached purpose-specific statement without modifying the license envelope. */
  async signDetached(request: MajikSignatureDetachedSignRequest): Promise<JsonObject> {
    const signingKey = this.#requireSigningKey();
    const algorithmIds = normalizeAlgorithms(
      request?.requiredAlgorithms,
      request?.allowExperimental === true,
    );
    if (!request || !(request.payload instanceof Uint8Array) || request.payload.byteLength === 0) {
      throw new MajikLicenseInputError("Detached signature payload must be a non-empty Uint8Array");
    }
    assertCanonicalTimestamp(request.timestamp, "detachedSignature.timestamp");
    if (request.validUntil !== undefined) {
      assertCanonicalTimestamp(request.validUntil, "detachedSignature.validUntil");
      if (Date.parse(request.validUntil) <= Date.parse(request.timestamp)) {
        throw new MajikLicenseInputError("Detached signature validUntil must be later than its timestamp");
      }
    }
    if (signingKey.isLocked) {
      throw new MajikLicenseCryptoError("The local MajikKey is locked");
    }
    if (!signingKey.hasKeys(algorithmIds)) {
      throw new MajikLicensePolicyError(
        "The local MajikKey is missing one or more required detached-signature algorithms",
        { context: { requiredAlgorithms: algorithmIds.join(",") } },
      );
    }
    let content: Uint8Array | undefined;
    try {
      content = joinDomainAndPayload(request.domain, request.payload);
      const record = await MajikSignatureRecordV2.sign(content, signingKey, {
        algorithms: algorithmIds,
        timestamp: request.timestamp,
        ...(request.validUntil !== undefined ? { validUntil: request.validUntil } : {}),
      });
      return toMajikSignatureRecordJsonObject(record.toJSON());
    } catch (error) {
      if (error instanceof MajikLicenseError) throw error;
      throw new MajikLicenseCryptoError("Unable to create the detached MJKLIC V2 signature record", { cause: error });
    } finally {
      content?.fill(0);
    }
  }

  /** Create the issuer's detached signature over the exact MJKLIC V1 finalization statement. */
  async signFinalization(
    statement: MajikLicenseFinalizationStatementV1,
    requiredAlgorithms: readonly string[],
    validUntil?: string,
    allowExperimental = false,
  ): Promise<JsonObject> {
    const signingKey = this.#requireSigningKey();
    const algorithmIds = normalizeAlgorithms(requiredAlgorithms, allowExperimental);
    validateFinalizationStatement(statement, algorithmIds);
    if (statement.sealedBy !== signingKey.fingerprint) {
      throw new MajikLicensePolicyError(
        "Finalization attestation must be signed by the envelope's issuer",
      );
    }
    if (signingKey.isLocked) {
      throw new MajikLicenseCryptoError("The issuer MajikKey is locked");
    }
    if (validUntil !== undefined) {
      assertCanonicalTimestamp(validUntil, "validUntil");
    }
    if (statement.finalizedAt === undefined) {
      throw new MajikLicenseInputError("Finalization timestamp is required");
    }

    try {
      const statementBytes = this.#cbor.encode(
        toCborValue(statement, "finalizationStatement"),
        MJKLIC_V1_CBOR_OPTIONS,
      );
      if (!(statementBytes instanceof Uint8Array) || statementBytes.byteLength === 0) {
        throw new MajikLicenseConfigurationError(
          "Deterministic-CBOR codec returned an empty finalization statement",
        );
      }
      const content = joinDomainAndPayload(
        MJKLIC_V1_FINALIZATION_DOMAIN,
        statementBytes,
      );
      const signature = await MajikSignatureRecordV2.sign(content, signingKey, {
        algorithms: algorithmIds,
        timestamp: statement.finalizedAt,
        validUntil,
      });
      return toMajikSignatureRecordJsonObject(signature.toJSON());
    } catch (error) {
      if (error instanceof MajikLicenseError) throw error;
      throw new MajikLicenseCryptoError(
        "Unable to sign the MJKLIC V1 finalization attestation",
        { cause: error },
      );
    }
  }

  #prepareSignRequest(request: MajikSignatureSignRequest): {
    algorithmIds: readonly KeyId[];
    content: Uint8Array;
    allowedSigners: readonly ExpectedSignerV2[];
    validUntil?: string;
    timestamp?: string;
  } {
    if (!request || typeof request !== "object") {
      throw new MajikLicenseInputError("Signature request must be an object");
    }
    const signingKey = this.#requireSigningKey();
    const algorithmIds = normalizeAlgorithms(
      request.requiredAlgorithms,
      request.allowExperimental === true,
    );
    if (!signingKey.hasKeys(algorithmIds)) {
      throw new MajikLicensePolicyError(
        "The local MajikKey is missing one or more issuer-required signing keys",
        { context: { requiredAlgorithms: algorithmIds.join(",") } },
      );
    }
    if (request.validUntil !== undefined) {
      assertCanonicalTimestamp(request.validUntil, "validUntil");
    }
    if (request.timestamp !== undefined) {
      assertCanonicalTimestamp(request.timestamp, "timestamp");
    }
    const allowedSigners = signerDescriptorsToExpected(
      request.signerAllowlist,
      algorithmIds,
    );
    return {
      algorithmIds,
      content: joinDomainAndPayload(request.domain, request.payload),
      allowedSigners,
      ...(request.validUntil !== undefined ? { validUntil: request.validUntil } : {}),
      ...(request.timestamp !== undefined ? { timestamp: request.timestamp } : {}),
    };
  }

  #requireSigningKey(): MajikKey {
    if (!this.#key) {
      throw new MajikLicenseConfigurationError(
        "This MajikSignatureV2Adapter is configured for verification only",
      );
    }
    return this.#key;
  }

}
