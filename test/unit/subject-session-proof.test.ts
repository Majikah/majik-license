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
import { buildSubjectSessionProofStatement, encodeSubjectSessionProofStatement } from "../../src/subject-proof/statement.js";
import { MJKLIC_V1_SUBJECT_SESSION_DOMAIN } from "../../src/protocol/v1/canonical.js";
import type { SubjectSessionChallengeV1, SubjectSessionProofStateProvider } from "../../src/core/types/subject-proof.js";
import type { TrustedIssuerKey } from "../../src/core/types/issuer.js";
import {
  createSubjectEnrollmentProofInputs,
  createSubjectEnrollmentTestStateProvider,
} from "../helpers/subject-enrollment.js";

const PASSPHRASE = "majik-license-session-proof-tests";
const ISSUER_ID = "publisher.session-test";
const ISSUER_KEY_ID = "publisher-session-key";
const AUDIENCE = "com.publisher.session-test";
const SUBJECT_ID = "subject-session-test";

let issuerKey: MajikKey;
let subjectKey: MajikKey;
let strangerKey: MajikKey;
let cbor: CborXDeterministicCodec;
let factory: MajikLicenseFactory;
let issuedLicense: Awaited<ReturnType<MajikLicenseIssuer["issue"]>>;
let trustedIssuer: TrustedIssuerKey;

async function createKey(label: string): Promise<MajikKey> {
  const mnemonic = await MajikKey.generateMnemonic(128, "en");
  return MajikKey.create(mnemonic, PASSPHRASE, label);
}

function createStateProvider() {
  let consumedProofDigest: string | undefined;
  let challenge: SubjectSessionChallengeV1 | undefined;
  let consumeCalls = 0;
  const provider: SubjectSessionProofStateProvider = {
    issueChallenge: async (request) => {
      const issued: SubjectSessionChallengeV1 = Object.freeze({
        challengeId: "session-challenge-001",
        nonce: new Uint8Array(32).fill(0x5a),
        issuedAt: request.now,
        expiresAt: new Date(Date.parse(request.now) + 60_000).toISOString(),
      });
      challenge = issued;
      return issued;
    },
    consumeChallenge: async (request) => {
      consumeCalls += 1;
      if (!challenge || request.challenge.challengeId !== challenge.challengeId) {
        return { status: "challenge-not-found" };
      }
      if (request.proofDigest.value === consumedProofDigest) {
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

function createVerifier(stateProvider?: SubjectSessionProofStateProvider): MajikLicenseVerifierV1Service {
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
    ...(stateProvider ? { subjectSessionProofStateProvider: stateProvider } : {}),
  });
}

async function createSessionProof(
  challenge: SubjectSessionChallengeV1,
  provedAt: string,
  algorithms?: readonly string[],
  signingKey: MajikKey = subjectKey,
) {
  const statement = buildSubjectSessionProofStatement({
    license: issuedLicense,
    challenge,
    subjectId: SUBJECT_ID,
    audience: AUDIENCE,
    provedAt,
    cbor,
  });
  const payload = encodeSubjectSessionProofStatement(statement, cbor);
  const signer = new MajikSignatureV2Adapter({ signingKey, cbor });
  const signature = await signer.signDetached({
    payload,
    domain: MJKLIC_V1_SUBJECT_SESSION_DOMAIN,
    requiredAlgorithms: algorithms ?? statement.requiredAlgorithms,
    timestamp: provedAt,
    validUntil: challenge.expiresAt,
  });
  return { challenge, provedAt, signature };
}

beforeAll(async () => {
  issuerKey = await createKey("session-test-issuer");
  subjectKey = await createKey("session-test-subject");
  strangerKey = await createKey("session-test-stranger");
  cbor = new CborXDeterministicCodec();
  factory = new MajikLicenseFactory({
    cbor,
    json: new StrictJsonCodecV1(),
  });

  const subjectKeyProvider = new MajikKeyProviderAdapter({
    resolveKey: (subjectId) => subjectId === SUBJECT_ID ? subjectKey : undefined,
  });
  const [subjectBinding] = await subjectKeyProvider.getSubjectKeyBindings(SUBJECT_ID);
  if (!subjectBinding) throw new Error("Expected a complete subject key binding");

  const issuerKeyProvider = new MajikKeyProviderAdapter({
    resolveKey: () => issuerKey,
  });
  const [issuerBinding] = await issuerKeyProvider.getSubjectKeyBindings(ISSUER_ID);
  if (!issuerBinding) throw new Error("Expected issuer public-key descriptors");
  trustedIssuer = Object.freeze({
    issuerId: ISSUER_ID,
    keyId: ISSUER_KEY_ID,
    signerId: issuerKey.fingerprint,
    keys: issuerBinding.keys,
    status: "active",
  });

  const now = Date.now();
  const payload = {
    schema: "MJKLIC-PAYLOAD" as const,
    schemaVersion: 1 as const,
    licenseId: "license-session-proof-001",
    issuer: {
      issuerId: ISSUER_ID,
      keyId: ISSUER_KEY_ID,
      signerId: issuerKey.fingerprint,
    },
    audience: [AUDIENCE],
    subjects: [{
      subjectId: SUBJECT_ID,
      keyBindings: [subjectBinding],
    }],
    entitlements: [{
      name: "feature.session",
      scope: { kind: "license" as const },
      quantity: 1,
    }],
    validity: {
      issuedAt: new Date(now - 30_000).toISOString(),
      expiresAt: new Date(now + 60 * 60_000).toISOString(),
    },
    acceptancePolicy: { mode: "none" as const },
    activationPolicy: { mode: "none" as const },
    subjectProofPolicy: { mode: "session" as const, maxAgeSeconds: 120 },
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
        subjectId === SUBJECT_ID && fingerprint === subjectKey.fingerprint
          ? subjectKey
          : undefined,
    },
  );
  issuedLicense = await issuer.issue(draft, { subjectEnrollmentProofs });
});

describe("MJKLIC V1 subject session proof-of-possession", () => {
  it("issues a context-bound challenge and verifies a full-algorithm detached proof", async () => {
    const state = createStateProvider();
    const verifier = createVerifier(state.provider);
    const now = new Date().toISOString();
    const challenge = await verifier.createSubjectSessionChallenge(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
    });

    expect(challenge.nonce).toBeInstanceOf(Uint8Array);
    expect(challenge.nonce.byteLength).toBe(32);

    const proof = await createSessionProof(challenge, now);
    const first = await verifier.verifyDetailed(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
      subjectSessionProof: proof,
    });
    expect(first.valid).toBe(true);
    expect(first.usable).toBe(true);
    expect(first.checks.subject).toBe(true);
    expect(first.issues).toEqual([]);

    const repeated = await verifier.verifyDetailed(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
      subjectSessionProof: proof,
    });
    expect(repeated.usable).toBe(true);
    expect(state.consumeCalls).toBe(2);
  });

  it("fails closed when the session proof is missing", async () => {
    const verifier = createVerifier(createStateProvider().provider);
    const result = await verifier.verifyDetailed(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
    });
    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("SUBJECT_SESSION_PROOF_REQUIRED");
  });

  it("rejects a partial hybrid signature before consuming the challenge", async () => {
    const state = createStateProvider();
    const verifier = createVerifier(state.provider);
    const now = new Date().toISOString();
    const challenge = await verifier.createSubjectSessionChallenge(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
    });
    const proof = await createSessionProof(challenge, now, ["classic:ed25519"]);
    const result = await verifier.verifyDetailed(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
      subjectSessionProof: proof,
    });
    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("SUBJECT_SESSION_PROOF_INVALID");
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects a different proof that attempts to reuse a consumed challenge", async () => {
    const state = createStateProvider();
    const verifier = createVerifier(state.provider);
    const now = new Date().toISOString();
    const challenge = await verifier.createSubjectSessionChallenge(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
    });
    const firstProof = await createSessionProof(challenge, now);
    const first = await verifier.verifyDetailed(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now: new Date(Date.parse(now) + 1).toISOString(),
      subjectSessionProof: firstProof,
    });
    expect(first.usable).toBe(true);

    const secondProvedAt = new Date(Date.parse(now) + 2).toISOString();
    const differentProof = await createSessionProof(challenge, secondProvedAt);
    const result = await verifier.verifyDetailed(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now: new Date(Date.parse(now) + 3).toISOString(),
      subjectSessionProof: differentProof,
    });
    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("SUBJECT_SESSION_PROOF_REPLAY");
  });

  it("enforces the V1 hard ceiling for signed session proof age", () => {
    expect(() => MajikLicenseFactory.createDraft({
      ...issuedLicense.payload,
      licenseId: "license-session-proof-age-overflow",
      subjectProofPolicy: { mode: "session", maxAgeSeconds: 86_401 },
    })).toThrow(/no greater than 86400/i);
  });

  it("rejects a detached proof made by a key other than the issuer-bound subject key", async () => {
    const state = createStateProvider();
    const verifier = createVerifier(state.provider);
    const now = new Date().toISOString();
    const challenge = await verifier.createSubjectSessionChallenge(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
    });
    const proof = await createSessionProof(challenge, now, undefined, strangerKey);
    const result = await verifier.verifyDetailed(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
      subjectSessionProof: proof,
    });
    expect(result.valid).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("SUBJECT_SESSION_PROOF_INVALID");
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects a challenge with a malformed nonce", async () => {
    const state = createStateProvider();
    const verifier = createVerifier(state.provider);
    const now = new Date().toISOString();
    const challenge = await verifier.createSubjectSessionChallenge(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
    });
    const proof = await createSessionProof(challenge, now);
    const malformed = {
      ...proof,
      challenge: { ...challenge, nonce: new Uint8Array(31).fill(0x5a) },
    };
    const result = await verifier.verifyDetailed(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
      subjectSessionProof: malformed,
    });
    expect(result.valid).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("SUBJECT_SESSION_CHALLENGE_INVALID");
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects proof replayed under a different requested audience", async () => {
    const state = createStateProvider();
    const verifier = createVerifier(state.provider);
    const now = new Date().toISOString();
    const challenge = await verifier.createSubjectSessionChallenge(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
    });
    const proof = await createSessionProof(challenge, now);
    const result = await verifier.verifyDetailed(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: "com.publisher.other",
      now,
      subjectSessionProof: proof,
    });
    expect(result.valid).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("AUDIENCE_MISMATCH");
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects expired challenges before consulting replay state", async () => {
    const state = createStateProvider();
    const verifier = createVerifier(state.provider);
    const now = new Date().toISOString();
    const issuedChallenge = await verifier.createSubjectSessionChallenge(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
    });
    const expiredChallenge: SubjectSessionChallengeV1 = {
      ...issuedChallenge,
      issuedAt: new Date(Date.parse(now) - 10_000).toISOString(),
      expiresAt: new Date(Date.parse(now) - 1_000).toISOString(),
    };
    const provedAt = new Date(Date.parse(now) - 2_000).toISOString();
    const proof = await createSessionProof(expiredChallenge, provedAt);
    const result = await verifier.verifyDetailed(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      now,
      subjectSessionProof: proof,
    });
    expect(result.valid).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("SUBJECT_SESSION_CHALLENGE_INVALID");
    expect(state.consumeCalls).toBe(0);
  });

  it("requires a configured durable challenge-state provider before challenge issuance", async () => {
    const verifier = createVerifier();
    await expect(verifier.createSubjectSessionChallenge(issuedLicense, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
    })).rejects.toThrow(/durable SubjectSessionProofStateProvider/i);
  });
});
