import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import { MajikKey, type KeyId } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  MajikHash,
  MajikSignatureRecordV2,
} from "@majikah/majik-signature";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import { MajikLicenseIssuerV1Service } from "../../src/issuer/majik-license-issuer-v1-service.js";
import { MajikKeyProviderAdapter } from "../../src/adapters/majik-key/majik-key-provider-adapter.js";
import { MajikSignatureV2Adapter } from "../../src/adapters/majik-signature/majik-signature-v2-adapter.js";
import { MajikLicenseVerifierV1Service } from "../../src/verifier/majik-license-verifier-v1-service.js";
import { MajikLicenseActivationReceiptVerifierV1 } from "../../src/activation/activation-receipt-verifier-v1.js";
import {
  computeActivationRecipientKeyBindingDigestV1,
  createActivationRecipientKeyProofV1,
  verifyActivationRecipientKeyProofV1,
} from "../../src/activation/enrollment.js";
import { encodeActivationReceiptStatementV1 } from "../../src/protocol/v1/activation-receipt.js";
import { MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN } from "../../src/protocol/v1/canonical.js";
import type { ActivationReceiptV1, ActivationReceiptStatementV1 } from "../../src/core/types/activation.js";
import type {
  ActivationChallengeRequest,
  ActivationChallengeV1,
  ActivationStateConsumptionRequest,
  ActivationStateProvider,
} from "../../src/activation/types.js";
import type { LicensePayloadV1 } from "../../src/core/types/payload.js";
import type { SignerDescriptor, SubjectKeyBinding } from "../../src/core/types/key.js";
import type { JsonObject } from "../../src/core/types/common.js";
import {
  createSubjectEnrollmentProofInputs,
  createSubjectEnrollmentTestStateProvider,
} from "../helpers/subject-enrollment.js";

const PASSPHRASE = "majik-license-activation-integration-test";
const ALGORITHMS = [...DEFAULT_SIGNATURE_ALGORITHMS];
const ISSUER_ID = "publisher.example";
const ISSUER_KEY_ID = "publisher-signing-key-01";
const AUTHORITY_ID = "publisher-activation-service";
const AUTHORITY_KEY_ID = "activation-key-01";
const AUDIENCE = "com.publisher.desktop";

let issuerKey: MajikKey;
let authorityKey: MajikKey;
let recipientKey: MajikKey;
let cbor: CborXDeterministicCodec;
let factory: MajikLicenseFactory;
let recipientBinding: SubjectKeyBinding;

async function createKey(label: string): Promise<MajikKey> {
  const mnemonic = await MajikKey.generateMnemonic(128, "en");
  return MajikKey.create(mnemonic, PASSPHRASE, label);
}

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function signerDescriptor(key: MajikKey): SignerDescriptor {
  return Object.freeze({
    signerId: key.fingerprint,
    keys: Object.freeze(ALGORITHMS.map((algorithmId) => Object.freeze({
      keyId: algorithmId,
      algorithmId,
      encoding: "base64url" as const,
      publicKey: base64Url(key.getPublicKey(algorithmId as KeyId)),
    }))),
  });
}

function issuerTrustProvider() {
  const descriptor = signerDescriptor(issuerKey);
  return {
    resolve: async (issuerId: string, keyId: string) =>
      issuerId === ISSUER_ID && keyId === ISSUER_KEY_ID
        ? {
            issuerId: ISSUER_ID,
            keyId: ISSUER_KEY_ID,
            signerId: issuerKey.fingerprint,
            keys: descriptor.keys,
            status: "active" as const,
          }
        : undefined,
  };
}

function activationAuthorityTrustProvider() {
  const descriptor = signerDescriptor(authorityKey);
  return {
    resolve: async (authorityId: string, keyId: string) =>
      authorityId === AUTHORITY_ID && keyId === AUTHORITY_KEY_ID
        ? {
            authorityId: AUTHORITY_ID,
            keyId: AUTHORITY_KEY_ID,
            signerId: authorityKey.fingerprint,
            keys: descriptor.keys,
            status: "active" as const,
          }
        : undefined,
  };
}

function memoryActivationStateProvider(maxActiveSeats = 1): ActivationStateProvider & {
  expireChallenge(challengeId: string): void;
} {
  const challenges = new Map<string, {
    readonly request: ActivationChallengeRequest;
    readonly challenge: ActivationChallengeV1;
    activeRequest?: ActivationStateConsumptionRequest;
  }>();
  const activationIds = new Map<string, string>();
  let challengeSequence = 0;

  return {
    issueChallenge: async (request) => {
      const now = Date.now();
      const activeReservations = [...challenges.values()].filter((entry) => {
        if (!entry.activeRequest) return Date.parse(entry.challenge.expiresAt) > now;
        const end = entry.activeRequest.expiresAt ?? entry.request.licenseExpiresAt;
        return end === undefined || Date.parse(end) > now;
      }).length;
      if (activeReservations >= maxActiveSeats) return { status: "seat-limit-exceeded" };

      const issuedAt = new Date(now).toISOString();
      const policyExpiry = request.licenseExpiresAt === undefined
        ? now + 5 * 60 * 1_000
        : Math.min(now + 5 * 60 * 1_000, Date.parse(request.licenseExpiresAt));
      if (policyExpiry <= now) return { status: "seat-limit-exceeded" };
      const challengeBase = {
        challengeId: "challenge-" + (++challengeSequence),
        issuedAt,
        expiresAt: new Date(policyExpiry).toISOString(),
        seatReference: "seat-" + challengeSequence,
        activationScope: request.activationScope ?? "default",
      } as const;
      const challenge: ActivationChallengeV1 = request.recipientKeyEnrollment === "first-time"
        ? Object.freeze({
            ...challengeBase,
            recipientKeyEnrollment: "first-time",
            nonce: Uint8Array.from(randomBytes(32)),
            recipientKeyFingerprint: request.recipientKeyFingerprint,
            recipientKeyBindingDigest: request.recipientKeyBindingDigest,
            recipientKeyAlgorithms: Object.freeze([...request.recipientKeyAlgorithms]),
          })
        : Object.freeze(challengeBase);
      challenges.set(challenge.challengeId, { request, challenge });
      return { status: "issued", challenge };
    },

    consumeChallenge: async (request) => {
      const stored = challenges.get(request.challengeId);
      if (!stored) return { status: "challenge-not-found" };
      if (stored.activeRequest) {
        return JSON.stringify(stored.activeRequest) === JSON.stringify(request)
          ? { status: "already-active" }
          : { status: "replay-detected" };
      }
      if (
        Date.now() >= Date.parse(stored.challenge.expiresAt) ||
        Date.parse(request.activatedAt) < Date.parse(stored.challenge.issuedAt) ||
        Date.parse(request.activatedAt) > Date.parse(stored.challenge.expiresAt)
      ) {
        return { status: "challenge-expired" };
      }
      const expected = stored.request;
      if (
        request.activationAuthority.authorityId !== expected.activationAuthority.authorityId ||
        request.activationAuthority.keyId !== expected.activationAuthority.keyId ||
        request.licenseId !== expected.licenseId ||
        JSON.stringify(request.finalizedLicenseDigest) !== JSON.stringify(expected.finalizedLicenseDigest) ||
        request.issuerId !== expected.issuerId ||
        request.subjectId !== expected.subjectId ||
        request.recipientKeyFingerprint !== expected.recipientKeyFingerprint ||
        request.deviceKeyFingerprint !== expected.deviceKeyFingerprint ||
        request.activationScope !== stored.challenge.activationScope ||
        request.seatReference !== stored.challenge.seatReference ||
        (expected.recipientKeyEnrollment === "first-time"
          ? request.recipientKeyEnrollment !== "first-time" ||
            JSON.stringify(request.recipientKeyBindingDigest) !== JSON.stringify(expected.recipientKeyBindingDigest) ||
            JSON.stringify(request.recipientKeyAlgorithms) !== JSON.stringify(expected.recipientKeyAlgorithms)
          : request.recipientKeyEnrollment === "first-time")
      ) {
        return { status: "challenge-binding-mismatch" };
      }

      const priorActivation = activationIds.get(request.activationId);
      if (priorActivation !== undefined) return { status: "activation-id-conflict" };

      stored.activeRequest = request;
      activationIds.set(request.activationId, request.challengeId);
      return { status: "consumed" };
    },
    expireChallenge: (challengeId) => {
      const stored = challenges.get(challengeId);
      if (!stored) throw new Error("Unknown test challenge");
      challenges.set(challengeId, {
        ...stored,
        challenge: Object.freeze({
          ...stored.challenge,
          expiresAt: new Date(Date.now() - 1_000).toISOString(),
        }),
      });
    },
  };
}

async function signActivationReceipt(
  licenseId: string,
  issuerId: string,
  finalizedLicenseDigest: { algorithm: string; value: string },
  activatedAt: string,
  expiresAt: string,
  challenge: ActivationChallengeV1,
  activationId = "activation-" + licenseId,
  subjectId = "subject-001",
  subjectBinding: SubjectKeyBinding = recipientBinding,
): Promise<ActivationReceiptV1> {
  const statement: ActivationReceiptStatementV1 = Object.freeze({
    protocolVersion: 1,
    payloadSchemaVersion: 1,
    containerVersion: 1,
    purpose: "activate-license",
    licenseId,
    finalizedLicenseDigest,
    issuerId,
    activationAuthority: {
      authorityId: AUTHORITY_ID,
      keyId: AUTHORITY_KEY_ID,
    },
    subjectId,
    recipientKeyBinding: subjectBinding,
    recipientKeyFingerprint: subjectBinding.fingerprint,
    requiredAlgorithms: ALGORITHMS,
    activationId,
    challengeId: challenge.challengeId,
    activatedAt,
    expiresAt,
    ...(challenge.seatReference !== undefined ? { seatReference: challenge.seatReference } : {}),
    ...(challenge.activationScope !== undefined ? { activationScope: challenge.activationScope } : {}),
  });
  const payload = encodeActivationReceiptStatementV1(cbor, statement);
  const domain = new TextEncoder().encode(MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN);
  const signedContent = new Uint8Array(domain.byteLength + payload.byteLength);
  signedContent.set(domain, 0);
  signedContent.set(payload, domain.byteLength);
  const record = await MajikSignatureRecordV2.sign(signedContent, authorityKey, {
    algorithms: ALGORITHMS as KeyId[],
    timestamp: activatedAt,
    validUntil: expiresAt,
  });
  signedContent.fill(0);
  return Object.freeze({
    format: "MJKLIC-ACTIVATION-RECEIPT",
    version: 1,
    statement,
    authoritySignature: record.toJSON() as unknown as JsonObject,
  });
}

describe("V1 activation receipt integration", () => {
  beforeAll(async () => {
    issuerKey = await createKey("MJKLIC integration issuer");
    authorityKey = await createKey("MJKLIC integration activation authority");
    recipientKey = await createKey("MJKLIC integration recipient");
    cbor = new CborXDeterministicCodec();
    factory = new MajikLicenseFactory({
      cbor,
      json: new StrictJsonCodecV1(),
    });
    const provider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await provider.getSubjectKeyBindings("subject-001");
    if (!binding) throw new Error("Expected a recipient key binding");
    recipientBinding = binding;
  }, 180_000);

  afterAll(() => {
    issuerKey?.lock();
    authorityKey?.lock();
    recipientKey?.lock();
  });

  it("serializes concurrent challenge reservations and idempotent activation commits in the provider contract", async () => {
    const now = Date.now();
    const request: ActivationChallengeRequest = {
      activationAuthority: { authorityId: AUTHORITY_ID, keyId: AUTHORITY_KEY_ID },
      licenseId: "license-activation-concurrent-reservation",
      finalizedLicenseDigest: { algorithm: "sha3-512", value: "c".repeat(128) },
      issuerId: ISSUER_ID,
      licenseIssuedAt: new Date(now - 60_000).toISOString(),
      licenseExpiresAt: new Date(now + 60 * 60 * 1_000).toISOString(),
      subjectId: "subject-001",
      recipientKeyFingerprint: recipientBinding.fingerprint,
    };
    const stateProvider = memoryActivationStateProvider(1);
    const reservations = await Promise.all([
      stateProvider.issueChallenge(request),
      stateProvider.issueChallenge(request),
    ]);

    const issued = reservations.filter((result) => result.status === "issued");
    expect(issued).toHaveLength(1);
    expect(reservations.filter((result) => result.status === "seat-limit-exceeded")).toHaveLength(1);
    const reservation = issued[0];
    if (!reservation || reservation.status !== "issued") {
      throw new Error("Expected exactly one concurrent activation challenge reservation");
    }

    const consumption: ActivationStateConsumptionRequest = {
      activationAuthority: request.activationAuthority,
      challengeId: reservation.challenge.challengeId,
      activationId: "activation-concurrent-reservation",
      licenseId: request.licenseId,
      finalizedLicenseDigest: request.finalizedLicenseDigest,
      issuerId: request.issuerId,
      subjectId: request.subjectId,
      recipientKeyFingerprint: request.recipientKeyFingerprint,
      requiredAlgorithms: [...ALGORITHMS],
      activatedAt: new Date().toISOString(),
      ...(reservation.challenge.seatReference !== undefined
        ? { seatReference: reservation.challenge.seatReference }
        : {}),
      ...(reservation.challenge.activationScope !== undefined
        ? { activationScope: reservation.challenge.activationScope }
        : {}),
    };
    const commits = await Promise.all([
      stateProvider.consumeChallenge(consumption),
      stateProvider.consumeChallenge(consumption),
    ]);
    expect(commits.map((result) => result.status).sort()).toEqual([
      "already-active",
      "consumed",
    ]);
  });

  it("keeps activation receipts isolated between subjects on the same multi-subject license", async () => {
    const secondRecipientKey = await createKey("MJKLIC integration second recipient");
    try {
      const keyProvider = new MajikKeyProviderAdapter({
        resolveKey: (subjectId) => {
          if (subjectId === "subject-001") return recipientKey;
          if (subjectId === "subject-002") return secondRecipientKey;
          return undefined;
        },
      });
      const [secondRecipientBinding] = await keyProvider.getSubjectKeyBindings("subject-002");
      if (!secondRecipientBinding) throw new Error("Expected subject-002 recipient binding");

      const nowMs = Date.now();
      const issuedAt = new Date(nowMs - 2_000).toISOString();
      const licenseExpiresAt = new Date(nowMs + 24 * 60 * 60 * 1_000).toISOString();
      const payload: LicensePayloadV1 = {
        schema: "MJKLIC-PAYLOAD",
        schemaVersion: 1,
        licenseId: "license-activation-multi-subject",
        issuer: {
          issuerId: ISSUER_ID,
          keyId: ISSUER_KEY_ID,
          signerId: issuerKey.fingerprint,
        },
        audience: [AUDIENCE],
        subjects: [
          { subjectId: "subject-001", keyBindings: [recipientBinding] },
          { subjectId: "subject-002", keyBindings: [secondRecipientBinding] },
        ],
        entitlements: [{
          name: "feature.premium",
          scope: { kind: "license" },
          quantity: 5,
        }],
        validity: { issuedAt, expiresAt: licenseExpiresAt },
        acceptancePolicy: { mode: "none" },
        activationPolicy: { mode: "required" },
      };
      const issuerService = new MajikLicenseIssuerV1Service({
        issuerId: ISSUER_ID,
        issuerKeyId: ISSUER_KEY_ID,
        signingKey: issuerKey,
        factory,
        cbor,
        signatureAdapter: new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor }),
        subjectEnrollmentStateProvider: createSubjectEnrollmentTestStateProvider(),
      });
      const issuer = new MajikLicenseIssuer(issuerService);
      const draft = MajikLicenseFactory.createDraft(payload);
      const subjectEnrollmentProofs = await createSubjectEnrollmentProofInputs(
        issuer,
        draft,
        cbor,
        {
          resolveSubjectKey: (subjectId, fingerprint) => {
            if (subjectId === "subject-001" && fingerprint === recipientBinding.fingerprint) {
              return recipientKey;
            }
            if (subjectId === "subject-002" && fingerprint === secondRecipientBinding.fingerprint) {
              return secondRecipientKey;
            }
            return undefined;
          },
        },
      );
      const license = await issuer.issue(draft, { subjectEnrollmentProofs });
      expect(license.isFinalized).toBe(true);
      const firstEnrolledBinding = license.payload.subjects
        .find((subject) => subject.subjectId === "subject-001")?.keyBindings?.[0];
      const secondEnrolledBinding = license.payload.subjects
        .find((subject) => subject.subjectId === "subject-002")?.keyBindings?.[0];
      if (!firstEnrolledBinding || !secondEnrolledBinding) {
        throw new Error("Expected issuer-enrolled bindings for both subjects");
      }

      const digest = MajikHash.digest(license.toBytes()).toJSON();
      const finalizedLicenseDigest = {
        algorithm: digest.alg.replace(/^hash:/, ""),
        value: digest.hash,
      };
      const stateProvider = memoryActivationStateProvider(2);
      const issueChallenge = async (
        subjectId: string,
        binding: SubjectKeyBinding,
      ): Promise<ActivationChallengeV1> => {
        const result = await stateProvider.issueChallenge({
          activationAuthority: { authorityId: AUTHORITY_ID, keyId: AUTHORITY_KEY_ID },
          licenseId: payload.licenseId,
          finalizedLicenseDigest,
          issuerId: ISSUER_ID,
          licenseIssuedAt: issuedAt,
          licenseExpiresAt,
          subjectId,
          recipientKeyFingerprint: binding.fingerprint,
        });
        if (result.status !== "issued") {
          throw new Error("Expected activation challenge for " + subjectId);
        }
        return result.challenge;
      };

      const firstChallenge = await issueChallenge("subject-001", firstEnrolledBinding);
      const secondChallenge = await issueChallenge("subject-002", secondEnrolledBinding);
      const activatedAt = new Date().toISOString();
      const receiptExpiresAt = new Date(Date.now() + 60 * 60 * 1_000).toISOString();
      const firstReceipt = await signActivationReceipt(
        payload.licenseId,
        ISSUER_ID,
        finalizedLicenseDigest,
        activatedAt,
        receiptExpiresAt,
        firstChallenge,
        "activation-subject-001",
        "subject-001",
        firstEnrolledBinding,
      );
      const secondReceipt = await signActivationReceipt(
        payload.licenseId,
        ISSUER_ID,
        finalizedLicenseDigest,
        activatedAt,
        receiptExpiresAt,
        secondChallenge,
        "activation-subject-002",
        "subject-002",
        secondEnrolledBinding,
      );
      const activationVerifier = new MajikLicenseActivationReceiptVerifierV1({
        cbor,
        signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
        authorityTrustProvider: activationAuthorityTrustProvider(),
        activationStateProvider: stateProvider,
      });
      const verifier = new MajikLicenseVerifierV1Service({
        factory,
        cbor,
        signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
        issuerTrustProvider: issuerTrustProvider(),
        activationReceiptVerifier: activationVerifier,
      });

      const firstBefore = await verifier.verifyDetailed(license, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: new Date().toISOString(),
      });
      const secondBefore = await verifier.verifyDetailed(license, {
        audience: AUDIENCE,
        subjectId: "subject-002",
        now: new Date().toISOString(),
      });
      expect(firstBefore).toMatchObject({ valid: true, activationStatus: "required", usable: false });
      expect(secondBefore).toMatchObject({ valid: true, activationStatus: "required", usable: false });

      const firstActivated = await verifier.verifyDetailed(license, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        activationReceipt: firstReceipt,
        now: new Date().toISOString(),
      });
      expect(firstActivated).toMatchObject({ valid: true, activationStatus: "activated", usable: true });

      const crossSubjectUse = await verifier.verifyDetailed(license, {
        audience: AUDIENCE,
        subjectId: "subject-002",
        activationReceipt: firstReceipt,
        now: new Date().toISOString(),
      });
      expect(crossSubjectUse.valid).toBe(true);
      expect(crossSubjectUse.usable).toBe(false);
      expect(crossSubjectUse.activationStatus).toBe("invalid");
      expect(crossSubjectUse.issues.map((issue) => issue.code))
        .toContain("ACTIVATION_RECEIPT_BINDING_INVALID");

      const secondStillPending = await verifier.verifyDetailed(license, {
        audience: AUDIENCE,
        subjectId: "subject-002",
        now: new Date().toISOString(),
      });
      expect(secondStillPending).toMatchObject({
        valid: true,
        activationStatus: "required",
        usable: false,
      });

      const secondActivated = await verifier.verifyDetailed(license, {
        audience: AUDIENCE,
        subjectId: "subject-002",
        activationReceipt: secondReceipt,
        now: new Date().toISOString(),
      });
      expect(secondActivated).toMatchObject({ valid: true, activationStatus: "activated", usable: true });

      const firstRemainsActivated = await verifier.verifyDetailed(license, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        activationReceipt: firstReceipt,
        now: new Date().toISOString(),
      });
      expect(firstRemainsActivated).toMatchObject({
        valid: true,
        activationStatus: "activated",
        usable: true,
      });
    } finally {
      secondRecipientKey.lock();
    }
  });
  it("supports activation-time first-key enrollment for a keyless subject with authority-verified proof", async () => {
    const firstTimeRecipientKey = await createKey("MJKLIC activation-time first recipient");
    try {
      const keyProvider = new MajikKeyProviderAdapter({
        resolveKey: (subjectId) => subjectId === "subject-001" ? firstTimeRecipientKey : undefined,
      });
      const [firstTimeBinding] = await keyProvider.getSubjectKeyBindings("subject-001");
      if (!firstTimeBinding) throw new Error("Expected first-time recipient public-key binding");

      const nowMs = Date.now();
      const issuedAt = new Date(nowMs - 2_000).toISOString();
      const licenseExpiresAt = new Date(nowMs + 24 * 60 * 60 * 1_000).toISOString();
      const payload: LicensePayloadV1 = {
        schema: "MJKLIC-PAYLOAD",
        schemaVersion: 1,
        licenseId: "license-activation-first-key",
        issuer: {
          issuerId: ISSUER_ID,
          keyId: ISSUER_KEY_ID,
          signerId: issuerKey.fingerprint,
        },
        audience: [AUDIENCE],
        subjects: [{ subjectId: "subject-001", keyBindings: [] }],
        entitlements: [{
          name: "feature.premium",
          scope: { kind: "license" },
          quantity: 5,
        }],
        validity: { issuedAt, expiresAt: licenseExpiresAt },
        acceptancePolicy: { mode: "none" },
        activationPolicy: { mode: "required" },
      };
      const issuerService = new MajikLicenseIssuerV1Service({
        issuerId: ISSUER_ID,
        issuerKeyId: ISSUER_KEY_ID,
        signingKey: issuerKey,
        factory,
        cbor,
        signatureAdapter: new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor }),
        subjectEnrollmentStateProvider: createSubjectEnrollmentTestStateProvider(),
      });
      const issuer = new MajikLicenseIssuer(issuerService);
      const license = await issuer.issue(MajikLicenseFactory.createDraft(payload));
      expect(license.isFinalized).toBe(true);
      expect(license.payload.subjects[0]?.keyBindings ?? []).toHaveLength(0);

      const digest = MajikHash.digest(license.toBytes()).toJSON();
      const finalizedLicenseDigest = {
        algorithm: digest.alg.replace(/^hash:/, ""),
        value: digest.hash,
      };
      const recipientKeyBindingDigest = computeActivationRecipientKeyBindingDigestV1(firstTimeBinding, cbor);
      const recipientKeyAlgorithms = firstTimeBinding.keys.map((key) => key.algorithmId).sort();
      const stateProvider = memoryActivationStateProvider(1);
      const issued = await stateProvider.issueChallenge({
        activationAuthority: { authorityId: AUTHORITY_ID, keyId: AUTHORITY_KEY_ID },
        licenseId: payload.licenseId,
        finalizedLicenseDigest,
        issuerId: ISSUER_ID,
        licenseIssuedAt: issuedAt,
        licenseExpiresAt,
        subjectId: "subject-001",
        recipientKeyFingerprint: firstTimeBinding.fingerprint,
        recipientKeyEnrollment: "first-time",
        recipientKeyBindingDigest,
        recipientKeyAlgorithms,
      });
      expect(issued.status).toBe("issued");
      if (issued.status !== "issued" || issued.challenge.recipientKeyEnrollment !== "first-time") {
        throw new Error("Expected a first-time activation challenge");
      }
      expect(issued.challenge.nonce).toHaveLength(32);

      const provedAt = new Date().toISOString();
      const localSigningAdapter = new MajikSignatureV2Adapter({ signingKey: firstTimeRecipientKey, cbor });
      const proof = await createActivationRecipientKeyProofV1({
        license,
        subjectId: "subject-001",
        activationAuthority: { authorityId: AUTHORITY_ID, keyId: AUTHORITY_KEY_ID },
        recipientKeyBinding: firstTimeBinding,
        challenge: issued.challenge,
        provedAt,
        cbor,
        signingProvider: {
          signDetached: (request) => localSigningAdapter.signDetached(request),
        },
      });
      const proofVerifier = new MajikSignatureV2Adapter({ cbor });
      await expect(verifyActivationRecipientKeyProofV1({
        license,
        subjectId: "subject-001",
        activationAuthority: { authorityId: AUTHORITY_ID, keyId: AUTHORITY_KEY_ID },
        recipientKeyBinding: firstTimeBinding,
        expectedChallenge: issued.challenge,
        proof,
        signatureAdapter: proofVerifier,
        now: provedAt,
        cbor,
      })).resolves.toBe(true);

      if (proof.challenge.recipientKeyEnrollment !== "first-time") {
        throw new Error("Expected first-time enrollment proof challenge shape");
      }
      const tamperedProof = {
        ...proof,
        challenge: {
          ...proof.challenge,
          nonce: Uint8Array.from([...proof.challenge.nonce].map((byte, index) =>
            index === 0 ? byte ^ 0xff : byte,
          )),
        },
      };
      await expect(verifyActivationRecipientKeyProofV1({
        license,
        subjectId: "subject-001",
        activationAuthority: { authorityId: AUTHORITY_ID, keyId: AUTHORITY_KEY_ID },
        recipientKeyBinding: firstTimeBinding,
        expectedChallenge: issued.challenge,
        proof: tamperedProof,
        signatureAdapter: proofVerifier,
        now: provedAt,
        cbor,
      })).resolves.toBe(false);

      // The activation authority signs the existing receipt only after verifying the transient proof above.
      const activatedAt = new Date().toISOString();
      const receiptExpiresAt = new Date(Date.now() + 60 * 60 * 1_000).toISOString();
      const activationVerifier = new MajikLicenseActivationReceiptVerifierV1({
        cbor,
        signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
        authorityTrustProvider: activationAuthorityTrustProvider(),
        activationStateProvider: stateProvider,
      });
      const verifier = new MajikLicenseVerifierV1Service({
        factory,
        cbor,
        signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
        issuerTrustProvider: issuerTrustProvider(),
        activationReceiptVerifier: activationVerifier,
      });

      const alternateRecipientKey = await createKey("MJKLIC activation alternate key set");
      try {
        const alternateProvider = new MajikKeyProviderAdapter({
          resolveKey: (subjectId) => subjectId === "subject-001" ? alternateRecipientKey : undefined,
        });
        const [alternateBinding] = await alternateProvider.getSubjectKeyBindings("subject-001");
        if (!alternateBinding) throw new Error("Expected alternate recipient public-key binding");
        const mismatchedBinding: SubjectKeyBinding = {
          ...alternateBinding,
          fingerprint: firstTimeBinding.fingerprint,
        };
        const mismatchedReceipt = await signActivationReceipt(
          payload.licenseId,
          ISSUER_ID,
          finalizedLicenseDigest,
          activatedAt,
          receiptExpiresAt,
          issued.challenge,
          "activation-keyset-mismatch",
          "subject-001",
          mismatchedBinding,
        );
        const mismatchedResult = await verifier.verifyDetailed(license, {
          audience: AUDIENCE,
          subjectId: "subject-001",
          activationReceipt: mismatchedReceipt,
          now: new Date().toISOString(),
        });
        expect(mismatchedResult).toMatchObject({
          valid: true,
          activationStatus: "invalid",
          usable: false,
        });
        expect(mismatchedResult.issues.map((issue) => issue.code))
          .toContain("ACTIVATION_CHALLENGE_BINDING_MISMATCH");
      } finally {
        alternateRecipientKey.lock();
      }

      const receipt = await signActivationReceipt(
        payload.licenseId,
        ISSUER_ID,
        finalizedLicenseDigest,
        activatedAt,
        receiptExpiresAt,
        issued.challenge,
        "activation-first-key",
        "subject-001",
        firstTimeBinding,
      );
      expect(receipt.statement).not.toHaveProperty("recipientKeyProof");
      const result = await verifier.verifyDetailed(license, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        activationReceipt: receipt,
        now: new Date().toISOString(),
      });
      expect(result).toMatchObject({
        valid: true,
        finalized: true,
        activationStatus: "activated",
        usable: true,
      });
      expect(result.checks.activation).toBe(true);
    } finally {
      firstTimeRecipientKey.lock();
    }
  });

  it("makes a finalized activation-required license usable only after trusted receipt verification", async () => {
    const nowMs = Date.now();
    const issuedAt = new Date(nowMs - 2_000).toISOString();
    const licenseExpiresAt = new Date(nowMs + 24 * 60 * 60 * 1_000).toISOString();
    const payload: LicensePayloadV1 = {
      schema: "MJKLIC-PAYLOAD",
      schemaVersion: 1,
      licenseId: "license-activation-e2e",
      issuer: {
        issuerId: ISSUER_ID,
        keyId: ISSUER_KEY_ID,
        signerId: issuerKey.fingerprint,
      },
      audience: [AUDIENCE],
      subjects: [{
        subjectId: "subject-001",
        keyBindings: [recipientBinding],
      }],
      entitlements: [{
        name: "feature.premium",
        scope: { kind: "license" },
        quantity: 5,
      }],
      validity: {
        issuedAt,
        expiresAt: licenseExpiresAt,
      },
      acceptancePolicy: { mode: "none" },
      activationPolicy: { mode: "required" },
    };
    const issuerService = new MajikLicenseIssuerV1Service({
      issuerId: ISSUER_ID,
      issuerKeyId: ISSUER_KEY_ID,
      signingKey: issuerKey,
      factory,
      cbor,
      signatureAdapter: new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor }),
      subjectEnrollmentStateProvider: createSubjectEnrollmentTestStateProvider(),
    });
    const issuer = new MajikLicenseIssuer(issuerService);
    const draft = MajikLicenseFactory.createDraft(payload);
    const subjectEnrollmentProofs = await createSubjectEnrollmentProofInputs(
      issuer,
      draft,
      cbor,
      {
        resolveSubjectKey: (subjectId, fingerprint) =>
          subjectId === "subject-001" && fingerprint === recipientBinding.fingerprint
            ? recipientKey
            : undefined,
      },
    );
    const license = await issuer.issue(draft, { subjectEnrollmentProofs });
    expect(license.isFinalized).toBe(true);
    const enrolledBinding = license.payload.subjects
      .find((subject) => subject.subjectId === "subject-001")?.keyBindings?.[0];
    if (!enrolledBinding) throw new Error("Expected issuer-enrolled subject binding");

    const digest = MajikHash.digest(license.toBytes()).toJSON();
    const finalizedLicenseDigest = {
      algorithm: digest.alg.replace(/^hash:/, ""),
      value: digest.hash,
    };
    const stateProvider = memoryActivationStateProvider(1);
    const challengeResult = await stateProvider.issueChallenge({
      activationAuthority: { authorityId: AUTHORITY_ID, keyId: AUTHORITY_KEY_ID },
      licenseId: payload.licenseId,
      finalizedLicenseDigest,
      issuerId: ISSUER_ID,
      licenseIssuedAt: issuedAt,
      licenseExpiresAt,
      subjectId: "subject-001",
      recipientKeyFingerprint: recipientBinding.fingerprint,
    });
    expect(challengeResult.status).toBe("issued");
    if (challengeResult.status !== "issued") throw new Error("Expected activation challenge issuance");
    const activatedAt = new Date().toISOString();
    const receiptExpiresAt = new Date(Date.now() + 60 * 60 * 1_000).toISOString();
    const receipt = await signActivationReceipt(
      payload.licenseId,
      ISSUER_ID,
      finalizedLicenseDigest,
      activatedAt,
      receiptExpiresAt,
      challengeResult.challenge,
      "activation-" + payload.licenseId,
      "subject-001",
      enrolledBinding,
    );
    const activationVerifier = new MajikLicenseActivationReceiptVerifierV1({
      cbor,
      signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
      authorityTrustProvider: activationAuthorityTrustProvider(),
      activationStateProvider: stateProvider,
    });
    const verifier = new MajikLicenseVerifierV1Service({
      factory,
      cbor,
      signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
      issuerTrustProvider: issuerTrustProvider(),
      activationReceiptVerifier: activationVerifier,
    });

    const beforeActivation = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });
    expect(beforeActivation).toMatchObject({
      valid: true,
      finalized: true,
      activationStatus: "required",
      usable: false,
    });

    const result = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      activationReceipt: receipt,
      now: new Date().toISOString(),
    });
    expect(result).toMatchObject({
      valid: true,
      finalized: true,
      activationStatus: "activated",
      usable: true,
    });
    expect(result.checks.activation).toBe(true);

    // An existing issuer binding never falls back to activation-time enrollment.
    const alternateRecipientKey = await createKey("MJKLIC activation alternate recipient");
    try {
      const alternateProvider = new MajikKeyProviderAdapter({
        resolveKey: (subjectId) => subjectId === "subject-001" ? alternateRecipientKey : undefined,
      });
      const [alternateBinding] = await alternateProvider.getSubjectKeyBindings("subject-001");
      if (!alternateBinding) throw new Error("Expected alternate recipient public-key binding");
      const mismatchedReceipt = await signActivationReceipt(
        payload.licenseId,
        ISSUER_ID,
        finalizedLicenseDigest,
        activatedAt,
        receiptExpiresAt,
        challengeResult.challenge,
        "activation-wrong-recipient-key",
        "subject-001",
        alternateBinding,
      );
      const mismatchedResult = await verifier.verifyDetailed(license, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        activationReceipt: mismatchedReceipt,
        now: new Date().toISOString(),
      });
      expect(mismatchedResult).toMatchObject({
        valid: true,
        activationStatus: "invalid",
        usable: false,
      });
      expect(mismatchedResult.issues.map((issue) => issue.code))
        .toContain("ACTIVATION_RECEIPT_BINDING_INVALID");
    } finally {
      alternateRecipientKey.lock();
    }

    // Challenge expiry closes the issuance window, not an already committed activation.
    stateProvider.expireChallenge(challengeResult.challenge.challengeId);

    const repeated = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      activationReceipt: receipt,
      now: new Date().toISOString(),
    });
    expect(repeated).toMatchObject({
      valid: true,
      activationStatus: "activated",
      usable: true,
    });

    const replay = await signActivationReceipt(
      payload.licenseId,
      ISSUER_ID,
      finalizedLicenseDigest,
      activatedAt,
      receiptExpiresAt,
      challengeResult.challenge,
      "different-activation-id",
      "subject-001",
      enrolledBinding,
    );
    const replayResult = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      activationReceipt: replay,
      now: new Date().toISOString(),
    });
    expect(replayResult).toMatchObject({
      valid: true,
      activationStatus: "invalid",
      usable: false,
    });
    expect(replayResult.issues).toEqual(expect.arrayContaining([
      expect.objectContaining({ code: "ACTIVATION_REPLAY_DETECTED" }),
    ]));

    const secondChallenge = await stateProvider.issueChallenge({
      activationAuthority: { authorityId: AUTHORITY_ID, keyId: AUTHORITY_KEY_ID },
      licenseId: payload.licenseId,
      finalizedLicenseDigest,
      issuerId: ISSUER_ID,
      licenseIssuedAt: issuedAt,
      licenseExpiresAt,
      subjectId: "subject-001",
      recipientKeyFingerprint: recipientBinding.fingerprint,
    });
    expect(secondChallenge).toEqual({ status: "seat-limit-exceeded" });
  });
});
