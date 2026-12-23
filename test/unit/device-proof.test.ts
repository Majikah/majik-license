import { beforeAll, describe, expect, it } from "vitest";
import { MajikKey } from "@majikah/majik-key";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import { MajikLicenseIssuerV1Service } from "../../src/issuer/majik-license-issuer-v1-service.js";
import { MajikKeyProviderAdapter } from "../../src/adapters/majik-key/majik-key-provider-adapter.js";
import { MajikSignatureV2Adapter } from "../../src/adapters/majik-signature/majik-signature-v2-adapter.js";
import { MajikLicenseVerifierV1Service } from "../../src/verifier/majik-license-verifier-v1-service.js";
import { createDeviceProofV1 } from "../../src/device/statement.js";
import {
  buildSubjectSessionProofStatement,
  encodeSubjectSessionProofStatement,
} from "../../src/subject-proof/statement.js";
import { MJKLIC_V1_SUBJECT_SESSION_DOMAIN } from "../../src/protocol/v1/canonical.js";
import type {
  DeviceKeyRegistryProvider,
  DeviceProofChallengeV1,
  DeviceProofChallengeIssueRequest,
  DeviceProofStateProvider,
  RegisteredDeviceKeyV1,
} from "../../src/core/types/device.js";
import type {
  SubjectSessionChallengeV1,
  SubjectSessionProofStateProvider,
} from "../../src/core/types/subject-proof.js";
import type { TrustedIssuerKey } from "../../src/core/types/issuer.js";
import {
  createSubjectEnrollmentProofInputs,
  createSubjectEnrollmentTestStateProvider,
} from "../helpers/subject-enrollment.js";
import type { MajikLicense } from "../../src/core/model/majik-license.js";

const PASSPHRASE = "majik-license-device-proof-tests";
const ISSUER_ID = "publisher.device-test";
const ISSUER_KEY_ID = "publisher-device-key";
const AUDIENCE = "com.publisher.device-test";
const SUBJECT_ID = "subject-device-test";

let issuerKey: MajikKey;
let subjectKey: MajikKey;
let deviceKey: MajikKey;
let strangerKey: MajikKey;
let cbor: CborXDeterministicCodec;
let factory: MajikLicenseFactory;
let trustedIssuer: TrustedIssuerKey;
let deviceRegistration: RegisteredDeviceKeyV1;
let deviceOnlyLicense: MajikLicense;
let combinedLicense: MajikLicense;

async function createKey(label: string): Promise<MajikKey> {
  const mnemonic = await MajikKey.generateMnemonic(128, "en");
  return MajikKey.create(mnemonic, PASSPHRASE, label);
}

function createDeviceStateProvider() {
  let challenge: DeviceProofChallengeV1 | undefined;
  let issuedContext: DeviceProofChallengeIssueRequest | undefined;
  let consumedProofDigest: string | undefined;
  let consumeCalls = 0;
  const provider: DeviceProofStateProvider = {
    issueChallenge: async (request) => {
      issuedContext = request;
      challenge = Object.freeze({
        challengeId: "device-challenge-" + request.deviceId,
        nonce: new Uint8Array(32).fill(0x6b),
        issuedAt: request.now,
        expiresAt: new Date(Date.parse(request.now) + 60_000).toISOString(),
      });
      consumedProofDigest = undefined;
      return challenge;
    },
    consumeChallenge: async (request) => {
      consumeCalls += 1;
      if (!challenge || request.challenge.challengeId !== challenge.challengeId) {
        return { status: "challenge-not-found" };
      }
      if (
        !issuedContext ||
        request.licenseId !== issuedContext.licenseId ||
        request.finalizedLicenseDigest.value !== issuedContext.finalizedLicenseDigest.value ||
        request.payloadDigest.value !== issuedContext.payloadDigest.value ||
        request.issuerId !== issuedContext.issuerId ||
        request.issuerKeyId !== issuedContext.issuerKeyId ||
        request.subjectId !== issuedContext.subjectId ||
        request.audience !== issuedContext.audience ||
        request.deviceId !== issuedContext.deviceId ||
        request.deviceSignerId !== issuedContext.deviceSignerId ||
        request.deviceKeySetDigest.value !== issuedContext.deviceKeySetDigest.value ||
        request.deviceKeyFingerprint !== issuedContext.deviceKeyFingerprint ||
        request.requiredAlgorithms.join("|") !== issuedContext.requiredAlgorithms.join("|") ||
        request.challenge.challengeId !== challenge.challengeId ||
        request.challenge.issuedAt !== challenge.issuedAt ||
        request.challenge.expiresAt !== challenge.expiresAt ||
        request.challenge.nonce.byteLength !== 32 ||
        request.challenge.nonce.some((byte, index) => byte !== challenge?.nonce[index])
      ) {
        return { status: "challenge-binding-mismatch" };
      }
      if (consumedProofDigest === request.proofDigest.value) {
        return { status: "already-consumed" };
      }
      if (consumedProofDigest !== undefined) {
        return { status: "replay-detected" };
      }
      consumedProofDigest = request.proofDigest.value;
      return { status: "consumed" };
    },
  };
  return {
    provider,
    get consumeCalls() { return consumeCalls; },
  };
}

function createSubjectSessionStateProvider(): SubjectSessionProofStateProvider {
  let challenge: SubjectSessionChallengeV1 | undefined;
  let consumedProofDigest: string | undefined;
  return {
    issueChallenge: async (request) => {
      challenge = Object.freeze({
        challengeId: "combined-session-challenge",
        nonce: new Uint8Array(32).fill(0x4c),
        issuedAt: request.now,
        expiresAt: new Date(Date.parse(request.now) + 60_000).toISOString(),
      });
      consumedProofDigest = undefined;
      return challenge;
    },
    consumeChallenge: async (request) => {
      if (!challenge || request.challenge.challengeId !== challenge.challengeId) {
        return { status: "challenge-not-found" };
      }
      if (consumedProofDigest === request.proofDigest.value) return { status: "already-consumed" };
      if (consumedProofDigest !== undefined) return { status: "replay-detected" };
      consumedProofDigest = request.proofDigest.value;
      return { status: "consumed" };
    },
  };
}

function createRegistryProvider(): DeviceKeyRegistryProvider {
  return {
    resolveRegisteredDevice: async (request) => {
      if (
        request.subjectId !== SUBJECT_ID ||
        request.deviceKeyFingerprint !== deviceRegistration.fingerprint ||
        request.issuerId !== ISSUER_ID
      ) {
        return undefined;
      }
      return deviceRegistration;
    },
  };
}

function createVerifier(options?: {
  readonly deviceState?: DeviceProofStateProvider;
  readonly sessionState?: SubjectSessionProofStateProvider;
}): MajikLicenseVerifierV1Service {
  return new MajikLicenseVerifierV1Service({
    factory,
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
    issuerTrustProvider: {
      resolve: async (issuerId, keyId) =>
        issuerId === trustedIssuer.issuerId && keyId === trustedIssuer.keyId
          ? trustedIssuer
          : undefined,
    },
    deviceKeyRegistryProvider: createRegistryProvider(),
    ...(options?.deviceState ? { deviceProofStateProvider: options.deviceState } : {}),
    ...(options?.sessionState ? { subjectSessionProofStateProvider: options.sessionState } : {}),
  });
}

async function issue(payload: Record<string, unknown>): Promise<MajikLicense> {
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
  const draft = MajikLicenseFactory.createDraft(payload as never);
  const subjectEnrollmentProofs = await createSubjectEnrollmentProofInputs(
    issuer,
    draft,
    cbor,
    {
      resolveSubjectKey: (subjectId, fingerprint) =>
        subjectId === SUBJECT_ID && fingerprint === subjectKey.fingerprint
          ? subjectKey
          : undefined,
    },
  );
  return await issuer.issue(draft, { subjectEnrollmentProofs });
}

async function createDeviceProof(
  license: MajikLicense,
  challenge: DeviceProofChallengeV1,
  provedAt: string,
  signingKey: MajikKey = deviceKey,
  algorithms?: readonly string[],
) {
  const signer = new MajikSignatureV2Adapter({ signingKey, cbor });
  const statement = await createDeviceProofV1({
    license,
    challenge,
    device: deviceRegistration,
    subjectId: SUBJECT_ID,
    audience: AUDIENCE,
    provedAt,
    cbor,
    signingProvider: {
      signDetached: (request) => signer.signDetached({
        ...request,
        ...(algorithms ? { requiredAlgorithms: algorithms } : {}),
      }),
    },
  });
  return statement;
}

async function createSessionProof(
  challenge: SubjectSessionChallengeV1,
  provedAt: string,
) {
  const statement = buildSubjectSessionProofStatement({
    license: combinedLicense,
    challenge,
    subjectId: SUBJECT_ID,
    audience: AUDIENCE,
    provedAt,
    cbor,
  });
  const payload = encodeSubjectSessionProofStatement(statement, cbor);
  const signature = await new MajikSignatureV2Adapter({ signingKey: subjectKey, cbor }).signDetached({
    payload,
    domain: MJKLIC_V1_SUBJECT_SESSION_DOMAIN,
    requiredAlgorithms: statement.requiredAlgorithms,
    timestamp: provedAt,
    validUntil: challenge.expiresAt,
  });
  return { challenge, provedAt, signature };
}

beforeAll(async () => {
  issuerKey = await createKey("device-test-issuer");
  subjectKey = await createKey("device-test-subject");
  deviceKey = await createKey("device-test-device");
  strangerKey = await createKey("device-test-stranger");
  cbor = new CborXDeterministicCodec();
  factory = new MajikLicenseFactory({ cbor, json: new StrictJsonCodecV1() });

  const issuerKeyProvider = new MajikKeyProviderAdapter({ resolveKey: () => issuerKey });
  const [issuerBinding] = await issuerKeyProvider.getSubjectKeyBindings(ISSUER_ID);
  if (!issuerBinding) throw new Error("Expected issuer public-key descriptors");
  trustedIssuer = Object.freeze({
    issuerId: ISSUER_ID,
    keyId: ISSUER_KEY_ID,
    signerId: issuerKey.fingerprint,
    keys: issuerBinding.keys,
    status: "active",
  });

  const deviceKeyProvider = new MajikKeyProviderAdapter({ resolveKey: () => deviceKey });
  const [deviceBinding] = await deviceKeyProvider.getSubjectKeyBindings(SUBJECT_ID);
  if (!deviceBinding) throw new Error("Expected device public-key descriptors");
  deviceRegistration = Object.freeze({
    deviceId: "device-registration-001",
    subjectId: SUBJECT_ID,
    fingerprint: deviceKey.fingerprint,
    signerId: deviceKey.fingerprint,
    keys: deviceBinding.keys,
    requiredAlgorithms: Object.freeze(deviceBinding.keys.map((key) => key.algorithmId)),
    status: "active",
    registeredAt: new Date(Date.now() - 10_000).toISOString(),
  });

  const issuedAt = new Date(Date.now() - 30_000).toISOString();
  const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString();
  deviceOnlyLicense = await issue({
    schema: "MJKLIC-PAYLOAD",
    schemaVersion: 1,
    licenseId: "license-device-proof-001",
    issuer: { issuerId: ISSUER_ID, keyId: ISSUER_KEY_ID, signerId: issuerKey.fingerprint },
    audience: [AUDIENCE],
    subjects: [{ subjectId: SUBJECT_ID }],
    entitlements: [{ name: "feature.device", scope: { kind: "license" }, quantity: 1 }],
    validity: { issuedAt, expiresAt },
    acceptancePolicy: { mode: "none" },
    activationPolicy: { mode: "none" },
    deviceBindingPolicy: {
      mode: "registered-key",
      required: true,
      allowedFingerprints: [deviceKey.fingerprint],
    },
  });

  const subjectKeyProvider = new MajikKeyProviderAdapter({ resolveKey: () => subjectKey });
  const [subjectBinding] = await subjectKeyProvider.getSubjectKeyBindings(SUBJECT_ID);
  if (!subjectBinding) throw new Error("Expected subject public-key binding");
  combinedLicense = await issue({
    schema: "MJKLIC-PAYLOAD",
    schemaVersion: 1,
    licenseId: "license-device-session-combined-001",
    issuer: { issuerId: ISSUER_ID, keyId: ISSUER_KEY_ID, signerId: issuerKey.fingerprint },
    audience: [AUDIENCE],
    subjects: [{ subjectId: SUBJECT_ID, keyBindings: [subjectBinding] }],
    entitlements: [{ name: "feature.combined", scope: { kind: "license" }, quantity: 1 }],
    validity: { issuedAt, expiresAt },
    acceptancePolicy: { mode: "none" },
    activationPolicy: { mode: "none" },
    subjectProofPolicy: { mode: "session", maxAgeSeconds: 120 },
    deviceBindingPolicy: {
      mode: "registered-key",
      required: true,
      allowedFingerprints: [deviceKey.fingerprint],
    },
  });
});

describe("MJKLIC V1 registered-device proof-of-possession", () => {
  it("prepares a device challenge and verifies a full-algorithm device signature", async () => {
    const state = createDeviceStateProvider();
    const verifier = createVerifier({ deviceState: state.provider });
    const now = new Date().toISOString();
    const challenge = await verifier.createDeviceProofChallenge(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    expect(challenge.nonce).toBeInstanceOf(Uint8Array);
    expect(challenge.nonce.byteLength).toBe(32);

    const deviceProof = await createDeviceProof(deviceOnlyLicense, challenge, now);
    const result = await verifier.verifyDetailed(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
      deviceProof,
    });
    expect(result.valid).toBe(true);
    expect(result.usable).toBe(true);
    expect(result.checks.device).toBe(true);
    expect(result.issues).toEqual([]);
  });

  it("fails closed when only a device fingerprint is supplied", async () => {
    const verifier = createVerifier({ deviceState: createDeviceStateProvider().provider });
    const result = await verifier.verifyDetailed(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
    });
    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("DEVICE_PROOF_REQUIRED");
  });

  it("rejects a detached proof signed by a key other than the trusted registration", async () => {
    const state = createDeviceStateProvider();
    const verifier = createVerifier({ deviceState: state.provider });
    const now = new Date().toISOString();
    const challenge = await verifier.createDeviceProofChallenge(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    const proof = await createDeviceProof(deviceOnlyLicense, challenge, now, strangerKey);
    const result = await verifier.verifyDetailed(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
      deviceProof: proof,
    });
    expect(result.valid).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("DEVICE_PROOF_INVALID");
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects a partial hybrid signature before consuming the challenge", async () => {
    const state = createDeviceStateProvider();
    const verifier = createVerifier({ deviceState: state.provider });
    const now = new Date().toISOString();
    const challenge = await verifier.createDeviceProofChallenge(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    const proof = await createDeviceProof(
      deviceOnlyLicense,
      challenge,
      now,
      deviceKey,
      ["classic:ed25519"],
    );
    const result = await verifier.verifyDetailed(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
      deviceProof: proof,
    });
    expect(result.valid).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("DEVICE_PROOF_INVALID");
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects fingerprints outside the issuer-signed allowlist", async () => {
    const state = createDeviceStateProvider();
    const verifier = createVerifier({ deviceState: state.provider });
    const now = new Date().toISOString();
    const challenge = await verifier.createDeviceProofChallenge(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    const proof = await createDeviceProof(deviceOnlyLicense, challenge, now);
    const result = await verifier.verifyDetailed(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: "attacker-selected-device",
      now,
      deviceProof: proof,
    });
    expect(result.valid).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("DEVICE_FINGERPRINT_NOT_ALLOWED");
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects state-provider challenges longer than the five-minute V1 ceiling", async () => {
    const verifier = new MajikLicenseVerifierV1Service({
      factory,
      cbor,
      signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
      issuerTrustProvider: {
        resolve: async (issuerId, keyId) =>
          issuerId === trustedIssuer.issuerId && keyId === trustedIssuer.keyId
            ? trustedIssuer
            : undefined,
      },
      deviceKeyRegistryProvider: createRegistryProvider(),
      deviceProofStateProvider: {
        issueChallenge: async (request) => ({
          challengeId: "overlong-device-challenge",
          nonce: new Uint8Array(32).fill(0x6b),
          issuedAt: request.now,
          expiresAt: new Date(Date.parse(request.now) + 301_000).toISOString(),
        }),
        consumeChallenge: async () => ({ status: "consumed" }),
      },
    });
    await expect(verifier.createDeviceProofChallenge(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
    })).rejects.toThrow(/invalid challenge/i);
  });

  it("rejects stale device proofs before challenge consumption", async () => {
    const state = createDeviceStateProvider();
    const verifier = createVerifier({ deviceState: state.provider });
    const now = new Date().toISOString();
    const challenge = await verifier.createDeviceProofChallenge(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    const proof = await createDeviceProof(deviceOnlyLicense, challenge, now);
    const staleNow = new Date(Date.parse(now) + 301_000).toISOString();
    const result = await verifier.verifyDetailed(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now: staleNow,
      deviceProof: proof,
    });
    expect(result.valid).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("DEVICE_CHALLENGE_INVALID");
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects malformed nonces before consulting replay state", async () => {
    const state = createDeviceStateProvider();
    const verifier = createVerifier({ deviceState: state.provider });
    const now = new Date().toISOString();
    const challenge = await verifier.createDeviceProofChallenge(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    const proof = await createDeviceProof(deviceOnlyLicense, challenge, now);
    const malformed = {
      ...proof,
      challenge: { ...challenge, nonce: new Uint8Array(31).fill(0x6b) },
    };
    const result = await verifier.verifyDetailed(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
      deviceProof: malformed,
    });
    expect(result.valid).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("DEVICE_CHALLENGE_INVALID");
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects a changed proof that reuses an already consumed device challenge", async () => {
    const state = createDeviceStateProvider();
    const verifier = createVerifier({ deviceState: state.provider });
    const now = new Date().toISOString();
    const challenge = await verifier.createDeviceProofChallenge(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    const firstProof = await createDeviceProof(deviceOnlyLicense, challenge, now);
    const first = await verifier.verifyDetailed(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
      deviceProof: firstProof,
    });
    expect(first.usable).toBe(true);

    const later = new Date(Date.parse(now) + 1).toISOString();
    const changedProof = await createDeviceProof(deviceOnlyLicense, challenge, later);
    const replay = await verifier.verifyDetailed(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now: new Date(Date.parse(now) + 2).toISOString(),
      deviceProof: changedProof,
    });
    expect(replay.valid).toBe(false);
    expect(replay.issues.map((issue) => issue.code)).toContain("DEVICE_PROOF_REPLAY");
  });

  it("allows exact-proof idempotency only through the state provider", async () => {
    const state = createDeviceStateProvider();
    const verifier = createVerifier({ deviceState: state.provider });
    const now = new Date().toISOString();
    const challenge = await verifier.createDeviceProofChallenge(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    const proof = await createDeviceProof(deviceOnlyLicense, challenge, now);
    const options = {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
      deviceProof: proof,
    };
    const first = await verifier.verifyDetailed(deviceOnlyLicense, options);
    const repeated = await verifier.verifyDetailed(deviceOnlyLicense, options);
    expect(first.usable).toBe(true);
    expect(repeated.usable).toBe(true);
    expect(state.consumeCalls).toBe(2);
  });

  it("prepares both independent challenges when session and device proof are required", async () => {
    const deviceState = createDeviceStateProvider();
    const sessionState = createSubjectSessionStateProvider();
    const verifier = createVerifier({
      deviceState: deviceState.provider,
      sessionState,
    });
    const now = new Date().toISOString();
    const challenges = await verifier.createRequiredProofChallenges(combinedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    expect(challenges.subjectSessionChallenge?.nonce.byteLength).toBe(32);
    expect(challenges.deviceChallenge?.nonce.byteLength).toBe(32);

    const subjectSessionProof = await createSessionProof(challenges.subjectSessionChallenge!, now);
    const deviceProof = await createDeviceProof(
      combinedLicense,
      challenges.deviceChallenge!,
      now,
    );
    const result = await verifier.verifyDetailed(combinedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      subjectSessionProof,
      deviceProof,
      now,
    });
    expect(result.valid).toBe(true);
    expect(result.usable).toBe(true);
    expect(result.checks.subject).toBe(true);
    expect(result.checks.device).toBe(true);
  });

  it("does not allow subject-session proof alone to satisfy registered-device policy", async () => {
    const deviceState = createDeviceStateProvider();
    const sessionState = createSubjectSessionStateProvider();
    const verifier = createVerifier({
      deviceState: deviceState.provider,
      sessionState,
    });
    const now = new Date().toISOString();
    const challenges = await verifier.createRequiredProofChallenges(combinedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    const subjectSessionProof = await createSessionProof(challenges.subjectSessionChallenge!, now);
    const result = await verifier.verifyDetailed(combinedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      subjectSessionProof,
      now,
    });
    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("DEVICE_PROOF_REQUIRED");
    expect(deviceState.consumeCalls).toBe(0);
  });

  it("does not allow device proof alone to satisfy subject-session policy", async () => {
    const deviceState = createDeviceStateProvider();
    const sessionState = createSubjectSessionStateProvider();
    const verifier = createVerifier({
      deviceState: deviceState.provider,
      sessionState,
    });
    const now = new Date().toISOString();
    const challenges = await verifier.createRequiredProofChallenges(combinedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    const deviceProof = await createDeviceProof(
      combinedLicense,
      challenges.deviceChallenge!,
      now,
    );
    const result = await verifier.verifyDetailed(combinedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      deviceProof,
      now,
    });
    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("SUBJECT_SESSION_PROOF_REQUIRED");
    expect(deviceState.consumeCalls).toBe(1);
  });

  it("does not allow a single-purpose challenge helper to bypass the other required proof", async () => {
    const verifier = createVerifier({
      deviceState: createDeviceStateProvider().provider,
      sessionState: createSubjectSessionStateProvider(),
    });
    await expect(verifier.createDeviceProofChallenge(combinedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
    })).rejects.toThrow(/createRequiredProofChallenges/i);
  });

  it("fails closed when durable device challenge state is unavailable", async () => {
    const challengeState = createDeviceStateProvider();
    const challengeVerifier = createVerifier({ deviceState: challengeState.provider });
    const now = new Date().toISOString();
    const challenge = await challengeVerifier.createDeviceProofChallenge(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    const proof = await createDeviceProof(deviceOnlyLicense, challenge, now);
    const noStateVerifier = createVerifier();
    const result = await noStateVerifier.verifyDetailed(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
      deviceProof: proof,
    });
    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("DEVICE_STATE_UNAVAILABLE");
  });

  it("fails closed when the trusted device registry is unavailable", async () => {
    const challengeState = createDeviceStateProvider();
    const challengeVerifier = createVerifier({ deviceState: challengeState.provider });
    const now = new Date().toISOString();
    const challenge = await challengeVerifier.createDeviceProofChallenge(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
    });
    const proof = await createDeviceProof(deviceOnlyLicense, challenge, now);
    const noRegistryVerifier = new MajikLicenseVerifierV1Service({
      factory,
      cbor,
      signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
      issuerTrustProvider: {
        resolve: async (issuerId, keyId) =>
          issuerId === trustedIssuer.issuerId && keyId === trustedIssuer.keyId
            ? trustedIssuer
            : undefined,
      },
      deviceProofStateProvider: challengeState.provider,
    });
    const result = await noRegistryVerifier.verifyDetailed(deviceOnlyLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      deviceKeyFingerprint: deviceKey.fingerprint,
      now,
      deviceProof: proof,
    });
    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("DEVICE_REGISTRY_UNAVAILABLE");
  });
});
