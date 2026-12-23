import { beforeAll, describe, expect, it } from "vitest";
import { MajikKey } from "@majikah/majik-key";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import { MajikLicenseIssuerV1Service } from "../../src/issuer/majik-license-issuer-v1-service.js";
import { MajikSignatureV2Adapter } from "../../src/adapters/majik-signature/majik-signature-v2-adapter.js";
import { MajikKeyProviderAdapter } from "../../src/adapters/majik-key/majik-key-provider-adapter.js";
import { createSubjectEnrollmentProofV1 } from "../../src/subject-enrollment/statement.js";
import type { SubjectEnrollmentChallengeV1, SubjectEnrollmentStateProvider } from "../../src/core/types/subject-enrollment.js";
import type { LicensePayloadV1 } from "../../src/core/types/payload.js";
import type { MajikLicenseDraft } from "../../src/core/model/majik-license-draft.js";
import {
  createSubjectEnrollmentTestStateProvider,
  createSubjectEnrollmentProofInputs,
} from "../helpers/subject-enrollment.js";

const PASSPHRASE = "majik-license-subject-enrollment-tests";
const ISSUER_ID = "publisher.subject-enrollment-test";
const ISSUER_KEY_ID = "publisher-subject-enrollment-key";
const AUDIENCE = "com.publisher.subject-enrollment-test";
const SUBJECT_ID = "subject-enrollment-test";

let issuerKey: MajikKey;
let subjectKey: MajikKey;
let strangerKey: MajikKey;
let cbor: CborXDeterministicCodec;
let factory: MajikLicenseFactory;
let subjectBinding: Awaited<ReturnType<MajikKeyProviderAdapter["getSubjectKeyBindings"]>>[number];

async function createKey(label: string): Promise<MajikKey> {
  const mnemonic = await MajikKey.generateMnemonic(128, "en");
  return MajikKey.create(mnemonic, PASSPHRASE, label);
}

function createTrackedStateProvider() {
  const inner = createSubjectEnrollmentTestStateProvider();
  let issueCalls = 0;
  let consumeCalls = 0;
  const provider: SubjectEnrollmentStateProvider = {
    issueChallenge: async (request) => {
      issueCalls += 1;
      return inner.issueChallenge(request);
    },
    consumeChallenge: async (request) => {
      consumeCalls += 1;
      return inner.consumeChallenge(request);
    },
  };
  return {
    provider,
    get issueCalls() { return issueCalls; },
    get consumeCalls() { return consumeCalls; },
  };
}

function createIssuer(stateProvider?: SubjectEnrollmentStateProvider): MajikLicenseIssuer {
  const service = new MajikLicenseIssuerV1Service({
    issuerId: ISSUER_ID,
    issuerKeyId: ISSUER_KEY_ID,
    signingKey: issuerKey,
    factory,
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor }),
    ...(stateProvider ? { subjectEnrollmentStateProvider: stateProvider } : {}),
  });
  return new MajikLicenseIssuer(service);
}

function createDraft(
  licenseId: string,
  subjects: LicensePayloadV1["subjects"] = [{
    subjectId: SUBJECT_ID,
    keyBindings: [subjectBinding],
  }],
): MajikLicenseDraft {
  const payload: LicensePayloadV1 = {
    schema: "MJKLIC-PAYLOAD",
    schemaVersion: 1,
    licenseId,
    issuer: {
      issuerId: ISSUER_ID,
      keyId: ISSUER_KEY_ID,
      signerId: issuerKey.fingerprint,
    },
    audience: [AUDIENCE],
    subjects,
    entitlements: [{
      name: "feature.enrollment",
      scope: { kind: "license" },
      quantity: 1,
    }],
    validity: {
      issuedAt: new Date(Date.now() - 30_000).toISOString(),
      expiresAt: new Date(Date.now() + 60 * 60_000).toISOString(),
    },
    acceptancePolicy: { mode: "none" },
    activationPolicy: { mode: "none" },
  };
  return MajikLicenseFactory.createDraft(payload);
}

async function createProof(
  issuer: MajikLicenseIssuer,
  draft: MajikLicenseDraft,
  options: {
    readonly challenge?: SubjectEnrollmentChallengeV1;
    readonly signingKey?: MajikKey;
    readonly provedAt?: string;
    readonly signingProvider?: {
      signDetached: (request: Parameters<MajikSignatureV2Adapter["signDetached"]>[0]) => ReturnType<MajikSignatureV2Adapter["signDetached"]>;
    };
    readonly nonce?: Uint8Array;
  } = {},
) {
  const challenge = options.challenge ?? await issuer.createSubjectEnrollmentChallenge(draft, {
    subjectId: SUBJECT_ID,
    keyFingerprint: subjectBinding.fingerprint,
  });
  const provedAt = options.provedAt ?? new Date(Math.max(
    Date.now(),
    Date.parse(challenge.issuedAt),
  )).toISOString();
  const signingAdapter = new MajikSignatureV2Adapter({
    signingKey: options.signingKey ?? subjectKey,
    cbor,
  });
  const selectedChallenge = options.nonce
    ? { ...challenge, nonce: options.nonce }
    : challenge;
  return createSubjectEnrollmentProofV1({
    draft,
    challenge: selectedChallenge,
    subjectId: SUBJECT_ID,
    keyFingerprint: subjectBinding.fingerprint,
    requiredAlgorithms: subjectBinding.keys.map((key) => key.algorithmId),
    provedAt,
    cbor,
    signingProvider: options.signingProvider ?? signingAdapter,
  });
}

beforeAll(async () => {
  issuerKey = await createKey("subject-enrollment-issuer");
  subjectKey = await createKey("subject-enrollment-recipient");
  strangerKey = await createKey("subject-enrollment-stranger");
  cbor = new CborXDeterministicCodec();
  factory = new MajikLicenseFactory({
    cbor,
    json: new StrictJsonCodecV1(),
  });
  const provider = new MajikKeyProviderAdapter({
    resolveKey: (subjectId) => subjectId === SUBJECT_ID ? subjectKey : undefined,
  });
  const [binding] = await provider.getSubjectKeyBindings(SUBJECT_ID);
  if (!binding) throw new Error("Expected a complete subject key binding");
  subjectBinding = binding;
});

describe("MJKLIC V1 subject-key enrollment proof-of-possession", () => {
  it("issues only after verifying a complete fresh proof and records issuer-generated provenance", async () => {
    const state = createTrackedStateProvider();
    const issuer = createIssuer(state.provider);
    const draft = createDraft("license-subject-enrollment-valid");
    const originalBinding = draft.payload.subjects[0]?.keyBindings?.[0];
    const proofs = await createSubjectEnrollmentProofInputs(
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

    const license = await issuer.issue(draft, { subjectEnrollmentProofs: proofs });
    const enrolledBinding = license.payload.subjects[0]?.keyBindings?.[0];
    expect(license.isFinalized).toBe(true);
    expect(enrolledBinding?.fingerprint).toBe(subjectBinding.fingerprint);
    expect(enrolledBinding?.enrolledAt).toEqual(expect.any(String));
    expect(enrolledBinding?.enrollmentProofId).toMatch(/^test-subject-enrollment-/);
    expect(originalBinding?.enrolledAt).toBeUndefined();
    expect(originalBinding?.enrollmentProofId).toBeUndefined();
    expect(state.issueCalls).toBe(1);
    expect(state.consumeCalls).toBe(1);
  });

  it("fails closed when a key-bound draft is issued without an enrollment provider", async () => {
    const issuer = createIssuer();
    const draft = createDraft("license-subject-enrollment-no-provider");
    await expect(issuer.issue(draft)).rejects.toThrow(/SubjectEnrollmentStateProvider is required/i);
  });

  it("fails closed when the trusted challenge-state provider throws during consumption", async () => {
    const provider: SubjectEnrollmentStateProvider = {
      issueChallenge: async (request) => ({
        challengeId: "state-provider-failure-challenge",
        nonce: new Uint8Array(32).fill(0x44),
        issuedAt: request.now,
        expiresAt: new Date(Date.parse(request.now) + 60_000).toISOString(),
      }),
      consumeChallenge: async () => {
        throw new Error("storage unavailable");
      },
    };
    const issuer = createIssuer(provider);
    const draft = createDraft("license-subject-enrollment-state-provider-failure");
    const proof = await createProof(issuer, draft);
    await expect(issuer.issue(draft, {
      subjectEnrollmentProofs: [{
        subjectId: SUBJECT_ID,
        keyFingerprint: subjectBinding.fingerprint,
        proof,
      }],
    })).rejects.toThrow(/Unable to consume subject enrollment challenge state/i);
  });

  it("fails closed when enrollment state exists but a key-bound draft has no proof", async () => {
    const issuer = createIssuer(createTrackedStateProvider().provider);
    const draft = createDraft("license-subject-enrollment-no-proof");
    await expect(issuer.issue(draft)).rejects.toThrow(/requires a verified enrollment proof/i);
  });

  it("rejects a detached proof signed by a key other than the proposed binding", async () => {
    const state = createTrackedStateProvider();
    const issuer = createIssuer(state.provider);
    const draft = createDraft("license-subject-enrollment-wrong-key");
    const proof = await createProof(issuer, draft, { signingKey: strangerKey });
    await expect(issuer.issue(draft, {
      subjectEnrollmentProofs: [{
        subjectId: SUBJECT_ID,
        keyFingerprint: subjectBinding.fingerprint,
        proof,
      }],
    })).rejects.toThrow(/signature verification failed/i);
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects a partial hybrid enrollment signature before consuming the challenge", async () => {
    const state = createTrackedStateProvider();
    const issuer = createIssuer(state.provider);
    const draft = createDraft("license-subject-enrollment-partial-hybrid");
    const challenge = await issuer.createSubjectEnrollmentChallenge(draft, {
      subjectId: SUBJECT_ID,
      keyFingerprint: subjectBinding.fingerprint,
    });
    const signer = new MajikSignatureV2Adapter({ signingKey: subjectKey, cbor });
    const proof = await createProof(issuer, draft, {
      challenge,
      signingProvider: {
        signDetached: (request) => signer.signDetached({
          ...request,
          requiredAlgorithms: ["classic:ed25519"],
        }),
      },
    });
    await expect(issuer.issue(draft, {
      subjectEnrollmentProofs: [{
        subjectId: SUBJECT_ID,
        keyFingerprint: subjectBinding.fingerprint,
        proof,
      }],
    })).rejects.toThrow();
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects a state-provider challenge longer than the five-minute V1 ceiling", async () => {
    const provider: SubjectEnrollmentStateProvider = {
      issueChallenge: async (request) => ({
        challengeId: "overlong-enrollment-challenge",
        nonce: new Uint8Array(32).fill(0x33),
        issuedAt: request.now,
        expiresAt: new Date(Date.parse(request.now) + 300_001).toISOString(),
      }),
      consumeChallenge: async (request) => ({ status: "consumed", consumedAt: request.consumedAt }),
    };
    const issuer = createIssuer(provider);
    const draft = createDraft("license-subject-enrollment-overlong-challenge");
    await expect(issuer.createSubjectEnrollmentChallenge(draft, {
      subjectId: SUBJECT_ID,
      keyFingerprint: subjectBinding.fingerprint,
    })).rejects.toThrow(/invalid lifetime/i);
  });

  it("rejects a valid proof when the draft license context changes", async () => {
    const state = createTrackedStateProvider();
    const issuer = createIssuer(state.provider);
    const originalDraft = createDraft("license-subject-enrollment-original");
    const proof = await createProof(issuer, originalDraft);
    const substitutedDraft = createDraft("license-subject-enrollment-substituted");
    await expect(issuer.issue(substitutedDraft, {
      subjectEnrollmentProofs: [{
        subjectId: SUBJECT_ID,
        keyFingerprint: subjectBinding.fingerprint,
        proof,
      }],
    })).rejects.toThrow(/signature verification failed/i);
    expect(state.consumeCalls).toBe(0);
  });

  it("rejects malformed nonces before consuming enrollment state", async () => {
    const state = createTrackedStateProvider();
    const issuer = createIssuer(state.provider);
    const draft = createDraft("license-subject-enrollment-bad-nonce");
    const validProof = await createProof(issuer, draft);
    const proof = {
      ...validProof,
      challenge: {
        ...validProof.challenge,
        nonce: new Uint8Array(31).fill(0x44),
      },
    };
    await expect(issuer.issue(draft, {
      subjectEnrollmentProofs: [{
        subjectId: SUBJECT_ID,
        keyFingerprint: subjectBinding.fingerprint,
        proof,
      }],
    })).rejects.toThrow(/nonce must contain exactly 32 bytes/i);
    expect(state.consumeCalls).toBe(0);
  });

  it("does not allow caller-supplied enrollment provenance to bypass key proof", async () => {
    const issuer = createIssuer(createTrackedStateProvider().provider);
    const draft = createDraft("license-subject-enrollment-forged-provenance", [{
      subjectId: SUBJECT_ID,
      keyBindings: [{
        ...subjectBinding,
        enrolledAt: new Date().toISOString(),
        enrollmentProofId: "caller-asserted-proof",
      }],
    }]);
    await expect(issuer.createSubjectEnrollmentChallenge(draft, {
      subjectId: SUBJECT_ID,
      keyFingerprint: subjectBinding.fingerprint,
    })).rejects.toThrow(/must not be supplied by the caller/i);
  });

  it("rejects changed-proof replay while allowing the exact same proof retry", async () => {
    const state = createTrackedStateProvider();
    const issuer = createIssuer(state.provider);
    const draft = createDraft("license-subject-enrollment-replay");
    const challenge = await issuer.createSubjectEnrollmentChallenge(draft, {
      subjectId: SUBJECT_ID,
      keyFingerprint: subjectBinding.fingerprint,
    });
    const provedAt = new Date(Math.max(
      Date.now(),
      Date.parse(challenge.issuedAt),
    )).toISOString();
    const proof = await createProof(issuer, draft, { challenge, provedAt });
    const proofInput = [{
      subjectId: SUBJECT_ID,
      keyFingerprint: subjectBinding.fingerprint,
      proof,
    }];
    const first = await issuer.issue(draft, { subjectEnrollmentProofs: proofInput });
    expect(first.payload.subjects[0]?.keyBindings?.[0]?.enrollmentProofId)
      .toBe(challenge.challengeId);

    const retry = await issuer.issue(draft, { subjectEnrollmentProofs: proofInput });
    expect(retry.isFinalized).toBe(true);
    expect(retry.payload.subjects[0]?.keyBindings?.[0]?.enrolledAt)
      .toBe(first.payload.subjects[0]?.keyBindings?.[0]?.enrolledAt);
    expect(state.consumeCalls).toBe(2);

    const changedProof = await createProof(issuer, draft, {
      challenge,
      provedAt: new Date(Date.parse(provedAt) + 1).toISOString(),
    });
    await expect(issuer.issue(draft, {
      subjectEnrollmentProofs: [{
        subjectId: SUBJECT_ID,
        keyFingerprint: subjectBinding.fingerprint,
        proof: changedProof,
      }],
    })).rejects.toThrow(/challenge was not accepted: replay-detected/i);
  });

  it("requires proof for every key binding in a multi-subject draft", async () => {
    const secondSubjectId = "subject-enrollment-second";
    const secondSubjectKey = await createKey("subject-enrollment-second-recipient");
    try {
      const secondProvider = new MajikKeyProviderAdapter({
        resolveKey: (subjectId) => subjectId === secondSubjectId ? secondSubjectKey : undefined,
      });
      const [secondBinding] = await secondProvider.getSubjectKeyBindings(secondSubjectId);
      if (!secondBinding) throw new Error("Expected second subject key binding");
      const state = createTrackedStateProvider();
      const issuer = createIssuer(state.provider);
      const draft = createDraft("license-subject-enrollment-multi", [
        { subjectId: SUBJECT_ID, keyBindings: [subjectBinding] },
        { subjectId: secondSubjectId, keyBindings: [secondBinding] },
      ]);
      const proofs = await createSubjectEnrollmentProofInputs(
        issuer,
        draft,
        cbor,
        {
          resolveSubjectKey: (subjectId, fingerprint) => {
            if (subjectId === SUBJECT_ID && fingerprint === subjectKey.fingerprint) return subjectKey;
            if (subjectId === secondSubjectId && fingerprint === secondSubjectKey.fingerprint) return secondSubjectKey;
            return undefined;
          },
        },
      );
      const license = await issuer.issue(draft, { subjectEnrollmentProofs: proofs });
      expect(license.payload.subjects.every((subject) =>
        subject.keyBindings?.every((binding) =>
          typeof binding.enrolledAt === "string" && typeof binding.enrollmentProofId === "string",
        ),
      )).toBe(true);
      await expect(issuer.issue(draft, {
        subjectEnrollmentProofs: proofs.slice(0, 1),
      })).rejects.toThrow(/exactly one subject enrollment proof/i);
    } finally {
      secondSubjectKey.lock();
    }
  });

  it("allows issuer-only issuance without enrollment state when the draft has no subject keys", async () => {
    const issuer = createIssuer();
    const draft = createDraft("license-subject-enrollment-no-keys", [{
      subjectId: SUBJECT_ID,
    }]);
    const license = await issuer.issue(draft);
    expect(license.isFinalized).toBe(true);
    expect(license.payload.subjects[0]?.keyBindings).toBeUndefined();
  });
});
