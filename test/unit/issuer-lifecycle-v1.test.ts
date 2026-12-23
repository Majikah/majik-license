import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MajikKey, type KeyId } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  MajikHash,
  MajikSignatureEnvelopeV2,
} from "@majikah/majik-signature";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { MJKLIC_V1_CBOR_OPTIONS, type CborValue } from "../../src/core/cbor/types.js";
import { MajikLicense } from "../../src/core/model/majik-license.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import { MajikLicenseIssuerV1Service } from "../../src/issuer/majik-license-issuer-v1-service.js";
import { MajikKeyProviderAdapter } from "../../src/adapters/majik-key/majik-key-provider-adapter.js";
import { MajikSignatureV2Adapter } from "../../src/adapters/majik-signature/majik-signature-v2-adapter.js";
import { DeterministicCborV1PayloadCanonicalizer } from "../../src/protocol/v1/canonical.js";
import { MJKLIC_V1_ACCEPTANCE_DOMAIN } from "../../src/protocol/v1/canonical.js";
import { MajikSignatureV2CborWireCodec } from "../../src/adapters/majik-signature/v2-cbor-wire-codec.js";
import type { SignerDescriptor } from "../../src/core/types/key.js";
import type { LicensePayloadV1 } from "../../src/core/types/payload.js";
import type { SubjectKeyBinding } from "../../src/core/types/key.js";
import type { JsonValue } from "../../src/core/types/common.js";
import type { RecipientAcceptanceStatementV1 } from "../../src/core/types/proofs.js";
import {
  createSubjectEnrollmentTestStateProvider,
  issueWithSubjectEnrollment,
} from "../helpers/subject-enrollment.js";

const PASSPHRASE = "majik-license-issuer-lifecycle-test";
const ALGORITHMS = [...DEFAULT_SIGNATURE_ALGORITHMS];
const ISSUED_AT = "2026-12-22T04:00:00.000Z";
const EXPIRES_AT = "2027-12-22T04:00:00.000Z";

let issuerKey: MajikKey;
let recipientKey: MajikKey;
let factory: MajikLicenseFactory;
let cbor: CborXDeterministicCodec;
let issuerCrypto: MajikSignatureV2Adapter;
let recipientCrypto: MajikSignatureV2Adapter;
let issuer: MajikLicenseIssuer;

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
  return {
    signerId: key.fingerprint,
    keys: ALGORITHMS.map((algorithmId) => ({
      keyId: algorithmId,
      algorithmId,
      encoding: "base64url",
      publicKey: base64Url(key.getPublicKey(algorithmId as KeyId)),
    })),
  };
}

function licenseDigest(bytes: Uint8Array) {
  const digest = MajikHash.digest(bytes).toJSON();
  return {
    algorithm: digest.alg.replace(/^hash:/, ""),
    value: digest.hash,
  };
}

function makeDraftPayload(
  acceptance: "none" | "all",
  binding?: SubjectKeyBinding,
): LicensePayloadV1 {
  return {
    schema: "MJKLIC-PAYLOAD",
    schemaVersion: 1,
    licenseId: acceptance === "none" ? "license-issuer-none" : "license-issuer-all",
    issuer: {
      issuerId: "publisher.example",
      keyId: "publisher-signing-key-01",
      signerId: issuerKey.fingerprint,
    },
    audience: ["com.publisher.desktop"],
    subjects: [{
      subjectId: "subject-001",
      ...(binding
        ? {
            acceptanceKeyBindingFingerprint: binding.fingerprint,
            keyBindings: [binding],
          }
        : {}),
    }],
    entitlements: [{
      name: "feature.premium",
      scope: { kind: "license" },
      value: true,
    }],
    validity: {
      issuedAt: ISSUED_AT,
      expiresAt: EXPIRES_AT,
    },
    acceptancePolicy: acceptance === "none" ? { mode: "none" } : { mode: "all" },
    activationPolicy: { mode: "none" },
  };
}

async function createIssuerFacade(): Promise<MajikLicenseIssuer> {
  issuerCrypto = new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor });
  const service = new MajikLicenseIssuerV1Service({
    issuerId: "publisher.example",
    issuerKeyId: "publisher-signing-key-01",
    signingKey: issuerKey,
    factory,
    cbor,
    signatureAdapter: issuerCrypto,
    subjectEnrollmentStateProvider: createSubjectEnrollmentTestStateProvider(),
  });
  return new MajikLicenseIssuer(service);
}

async function issueEnrolled(draft: ReturnType<typeof MajikLicenseFactory.createDraft>) {
  return issueWithSubjectEnrollment(issuer, draft, cbor, {
    resolveSubjectKey: (subjectId, fingerprint) =>
      subjectId === "subject-001" && fingerprint === recipientKey.fingerprint
        ? recipientKey
        : undefined,
  });
}

type AcceptanceStatementOverrides = Partial<Pick<
  RecipientAcceptanceStatementV1,
  | "licenseId"
  | "issuerId"
  | "issuerKeyId"
  | "payloadDigest"
  | "audience"
  | "subjectId"
  | "subjectKeyFingerprint"
  | "requiredAlgorithms"
>> & { readonly purpose?: string };

interface AcceptanceResponseOptions {
  readonly acceptedAt?: string;
  readonly signatureDomain?: string;
  readonly statementOverrides?: AcceptanceStatementOverrides;
}

async function createAcceptanceResponse(
  pending: MajikLicense,
  options: AcceptanceResponseOptions = {},
): Promise<MajikLicense> {
  const keyProvider = new MajikKeyProviderAdapter({
    resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
  });
  const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
  if (!binding) throw new Error("Expected a subject-001 acceptance-key binding");

  const canonicalPayload = new DeterministicCborV1PayloadCanonicalizer(cbor)
    .encode(pending.payload);
  const acceptedAt = options.acceptedAt ?? new Date().toISOString();
  const statement = {
    protocolVersion: 1,
    payloadSchemaVersion: 1,
    containerVersion: 1,
    purpose: "accept-license",
    licenseId: pending.payload.licenseId,
    issuerId: pending.payload.issuer.issuerId,
    issuerKeyId: pending.payload.issuer.keyId,
    payloadDigest: licenseDigest(canonicalPayload),
    audience: [...pending.payload.audience],
    subjectId: "subject-001",
    subjectKeyFingerprint: binding.fingerprint,
    requiredAlgorithms: ALGORITHMS,
    acceptedAt,
    ...options.statementOverrides,
  };
  const responseEnvelope = await recipientCrypto.appendSignature(
    pending.document.proofs.signatureEnvelope,
    {
      payload: cbor.encode(statement as unknown as CborValue, MJKLIC_V1_CBOR_OPTIONS),
      domain: options.signatureDomain ?? MJKLIC_V1_ACCEPTANCE_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      signerAllowlist: [signerDescriptor(issuerKey), signerDescriptor(recipientKey)],
      timestamp: acceptedAt,
      ...(pending.payload.validity.expiresAt !== undefined
        ? { validUntil: pending.payload.validity.expiresAt }
        : {}),
    },
  );

  return factory.fromJSON({
    ...pending.document,
    proofs: {
      ...pending.document.proofs,
      signatureEnvelope: responseEnvelope,
    },
  });
}

describe("MajikLicenseIssuerV1Service", () => {
  beforeAll(async () => {
    issuerKey = await createKey("MJKLIC issuer lifecycle");
    recipientKey = await createKey("MJKLIC recipient lifecycle");
    cbor = new CborXDeterministicCodec();
    factory = new MajikLicenseFactory({
      cbor,
      json: new StrictJsonCodecV1(),
    });
    recipientCrypto = new MajikSignatureV2Adapter({
      signingKey: recipientKey,
      cbor,
    });
    issuer = await createIssuerFacade();
  }, 180_000);

  afterAll(() => {
    issuerKey?.lock();
    recipientKey?.lock();
  });

  it("issues and immediately finalizes an issuer-only license", async () => {
    const draft = MajikLicenseFactory.createDraft(makeDraftPayload("none"));
    const license = await issueEnrolled(draft);

    expect(license.isFinalized).toBe(true);
    const envelope = MajikSignatureEnvelopeV2.fromJSON(
      license.document.proofs.signatureEnvelope,
    );
    expect(envelope.isSealed).toBe(true);
    expect(envelope.signatures).toHaveLength(1);
    expect(await issuerCrypto.verifySeal(
      license.document.proofs.signatureEnvelope,
    )).toBe(true);

    const attestation = license.document.proofs.finalizationAttestation!;
    expect(attestation.statement).toMatchObject({
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 1,
      licenseId: draft.payload.licenseId,
      issuerId: "publisher.example",
      sealedBy: issuerKey.fingerprint,
      requiredAlgorithms: ALGORITHMS,
      sealHash: { algorithm: "sha3-512" },
    });
    expect(attestation.statement.payloadDigest).toEqual(
      licenseDigest(new DeterministicCborV1PayloadCanonicalizer(cbor).encode(draft.payload)),
    );

    const sealedBytes = cbor.encode(
      new MajikSignatureV2CborWireCodec().envelopeToWire(
        license.document.proofs.signatureEnvelope,
      ),
      MJKLIC_V1_CBOR_OPTIONS,
    );
    expect(attestation.statement.sealedEnvelopeDigest).toEqual(licenseDigest(sealedBytes));
  });

  it("carries draft display metadata into finalization without changing authenticated data", async () => {
    const metadata = {
      software: { name: "Majik Suite", version: "4.2.0" },
      issuer: { name: "Publisher Display Name" },
      application: { name: "Desktop App" },
      "com.example.releaseTrack": "stable",
    };
    const draft = MajikLicenseFactory.createDraft(makeDraftPayload("none")).withMetadata(metadata);
    const license = await issueEnrolled(draft);

    expect(license.isFinalized).toBe(true);
    expect(license.metadata).toEqual(metadata);
    expect(license.document).toHaveProperty("metadata");
    expect(license.payload).toEqual(draft.payload);
    const canonicalizer = new DeterministicCborV1PayloadCanonicalizer(cbor);
    expect(canonicalizer.encode(license.payload)).toEqual(canonicalizer.encode(draft.payload));
    expect(license.document.proofs.finalizationAttestation).toEqual(
      expect.objectContaining({
        statement: expect.objectContaining({
          payloadDigest: licenseDigest(canonicalizer.encode(draft.payload)),
        }),
      }),
    );

    const updated = license.withMetadata({ ...metadata, description: "Display-only replacement" });
    expect(updated.payload).toEqual(license.payload);
    expect(updated.document.proofs).toEqual(license.document.proofs);
    expect(updated.metadata?.description).toBe("Display-only replacement");
    expect(await issuerCrypto.verifySeal(updated.document.proofs.signatureEnvelope)).toBe(true);

    const removed = updated.withMetadata(undefined);
    expect(removed.metadata).toBeUndefined();
    expect(removed.document).not.toHaveProperty("metadata");
    expect(removed.document.proofs).toEqual(license.document.proofs);
    expect(await issuerCrypto.verifySeal(removed.document.proofs.signatureEnvelope)).toBe(true);
  });

  it("issues a pending acceptance-enabled license, merges one verified recipient response, and finalizes", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    expect(binding).toBeDefined();

    const draft = MajikLicenseFactory.createDraft(makeDraftPayload("all", binding));
    const pending = await issueEnrolled(draft);
    expect(pending.isPending).toBe(true);
    expect(pending.document.proofs.finalizationAttestation).toBeUndefined();

    const canonicalPayload = new DeterministicCborV1PayloadCanonicalizer(cbor)
      .encode(pending.payload);
    const acceptedAt = new Date().toISOString();
    const statement = {
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 1,
      purpose: "accept-license",
      licenseId: pending.payload.licenseId,
      issuerId: pending.payload.issuer.issuerId,
      issuerKeyId: pending.payload.issuer.keyId,
      payloadDigest: licenseDigest(canonicalPayload),
      audience: [...pending.payload.audience],
      subjectId: "subject-001",
      subjectKeyFingerprint: binding!.fingerprint,
      requiredAlgorithms: ALGORITHMS,
      acceptedAt,
    };
    const statementBytes = cbor.encode(statement as unknown as CborValue, MJKLIC_V1_CBOR_OPTIONS);
    const signerAllowlist = [signerDescriptor(issuerKey), signerDescriptor(recipientKey)];
    const responseEnvelope = await recipientCrypto.appendSignature(
      pending.document.proofs.signatureEnvelope,
      {
        payload: statementBytes,
        domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
        requiredAlgorithms: ALGORITHMS,
        signerAllowlist,
        timestamp: acceptedAt,
        validUntil: pending.payload.validity.expiresAt,
      },
    );
    const recipientResponse = factory.fromJSON({
      ...pending.document,
      proofs: {
        ...pending.document.proofs,
        signatureEnvelope: responseEnvelope,
      },
    });

    const collected = await issuer.collectAcceptance(pending, recipientResponse);
    expect(collected.isPending).toBe(true);
    expect(MajikSignatureEnvelopeV2.fromJSON(
      collected.document.proofs.signatureEnvelope,
    ).signatures).toHaveLength(2);

    const finalized = await issuer.finalize(collected);
    expect(finalized.isFinalized).toBe(true);
    expect(MajikSignatureEnvelopeV2.fromJSON(
      finalized.document.proofs.signatureEnvelope,
    ).isSealed).toBe(true);
    expect(finalized.document.proofs.finalizationAttestation?.statement.licenseId)
      .toBe(pending.payload.licenseId);
  });

  it("refuses premature finalization and duplicate collection", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: () => recipientKey,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    const draft = MajikLicenseFactory.createDraft(makeDraftPayload("all", binding));
    const pending = await issueEnrolled(draft);

    await expect(issuer.finalize(pending)).rejects.toThrow(/every designated subject/i);

    const canonicalPayload = new DeterministicCborV1PayloadCanonicalizer(cbor)
      .encode(pending.payload);
    const acceptedAt = new Date().toISOString();
    const statement = {
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 1,
      purpose: "accept-license",
      licenseId: pending.payload.licenseId,
      issuerId: pending.payload.issuer.issuerId,
      issuerKeyId: pending.payload.issuer.keyId,
      payloadDigest: licenseDigest(canonicalPayload),
      audience: [...pending.payload.audience],
      subjectId: "subject-001",
      subjectKeyFingerprint: binding!.fingerprint,
      requiredAlgorithms: ALGORITHMS,
      acceptedAt,
    };
    const responseEnvelope = await recipientCrypto.appendSignature(
      pending.document.proofs.signatureEnvelope,
      {
        payload: cbor.encode(statement as never, MJKLIC_V1_CBOR_OPTIONS),
        domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
        requiredAlgorithms: ALGORITHMS,
        signerAllowlist: [signerDescriptor(issuerKey), signerDescriptor(recipientKey)],
        timestamp: acceptedAt,
        validUntil: pending.payload.validity.expiresAt,
      },
    );
    const response = factory.fromJSON({
      ...pending.document,
      proofs: {
        ...pending.document.proofs,
        signatureEnvelope: responseEnvelope,
      },
    });
    const collected = await issuer.collectAcceptance(pending, response);
    await expect(issuer.collectAcceptance(collected, response))
      .rejects.toThrow(/exactly one new/i);
  });

  it("preserves generated-key provisioning outside the license and finalizes the generated binding", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: () => recipientKey,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    let disposed = false;
    const recoveryMaterial = {
      keyFingerprint: binding!.fingerprint,
      recoveryProfileId: "test-provider:recovery:v1",
      mnemonicLanguage: "en",
      entropyBits: 128 as const,
      wordCount: 12 as const,
      takeMnemonic: () => "one-time test recovery phrase",
      dispose: () => { disposed = true; },
    };
    const metadata = {
      software: { name: "Majik Suite" },
      issuer: { name: "Publisher Display Name" },
      application: { name: "Desktop App" },
      "com.example.channel": "stable",
    };
    const draft = MajikLicenseFactory.createDraft(makeDraftPayload("none")).withMetadata(metadata);
    const result = await issuer.issueWithGeneratedRecipientKey(draft, {
      subjectId: "subject-001",
      recoveryProfile: {
        recoveryProfileId: "test-provider:recovery:v1",
        mnemonicLanguage: "en",
        entropyBits: 128,
      },
      recipientKeyProvisioner: {
        generateRecipientKey: async (request) => {
          expect(request.recoveryProfile).toEqual({
            recoveryProfileId: "test-provider:recovery:v1",
            mnemonicLanguage: "en",
            entropyBits: 128,
          });
          return {
            publicKeyBinding: binding!,
            signingProvider: recipientCrypto,
            recoveryMaterial,
          };
        },
      },
    });

    expect(result.license.isFinalized).toBe(true);
    expect(result.license.metadata).toEqual(metadata);
    expect(result.publicKeyBinding).toMatchObject({
      fingerprint: binding!.fingerprint,
      keys: binding!.keys,
      enrollmentProofId: expect.any(String),
      enrolledAt: expect.any(String),
    });
    expect(result.license.payload.subjects[0]?.keyBindings).toContainEqual(result.publicKeyBinding);
    const serializedLicense = JSON.stringify(result.license.toJSON());
    expect(serializedLicense).not.toMatch(/one-time test recovery phrase/i);
    expect(serializedLicense).not.toContain("test-provider:recovery:v1");

    expect(result.recipientProvisioning).toMatchObject({
      recoveryProfileId: "test-provider:recovery:v1",
      mnemonicLanguage: "en",
      entropyBits: 128,
      wordCount: 12,
    });
    expect(result.recipientProvisioning.takeMnemonic()).toBe("one-time test recovery phrase");
    expect(() => result.recipientProvisioning.takeMnemonic()).toThrow(/only once/i);
    result.recipientProvisioning.dispose();
    expect(disposed).toBe(true);
  });

  it("rejects inconsistent provider recovery metadata and disposes the one-time handle", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: () => recipientKey,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    let disposed = false;
    const draft = MajikLicenseFactory.createDraft(makeDraftPayload("none"));

    await expect(issuer.issueWithGeneratedRecipientKey(draft, {
      subjectId: "subject-001",
      recipientKeyProvisioner: {
        generateRecipientKey: async () => ({
          publicKeyBinding: binding!,
          signingProvider: recipientCrypto,
          recoveryMaterial: {
            keyFingerprint: binding!.fingerprint,
            recoveryProfileId: "test-provider:recovery:v1",
            mnemonicLanguage: "en",
            entropyBits: 128 as const,
            wordCount: 24 as const,
            takeMnemonic: () => "one-time test recovery phrase",
            dispose: () => { disposed = true; },
          },
        }),
      },
    })).rejects.toThrow(/wordCount must be 12/i);

    expect(disposed).toBe(true);
  });

  it("rejects a provider whose returned profile differs from the requested profile", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: () => recipientKey,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    let disposed = false;
    const draft = MajikLicenseFactory.createDraft(makeDraftPayload("none"));

    await expect(issuer.issueWithGeneratedRecipientKey(draft, {
      subjectId: "subject-001",
      recoveryProfile: {
        recoveryProfileId: "test-provider:recovery:v1",
        mnemonicLanguage: "en",
        entropyBits: 128,
      },
      recipientKeyProvisioner: {
        generateRecipientKey: async (request) => {
          expect(request.recoveryProfile?.entropyBits).toBe(128);
          return {
            publicKeyBinding: binding!,
            signingProvider: recipientCrypto,
            recoveryMaterial: {
              keyFingerprint: binding!.fingerprint,
              recoveryProfileId: "test-provider:recovery:v1",
              mnemonicLanguage: "en",
              entropyBits: 256,
              wordCount: 24,
              takeMnemonic: () => "one-time test recovery phrase",
              dispose: () => { disposed = true; },
            },
          };
        },
      },
    })).rejects.toThrow(/does not match the requested profile/i);

    expect(disposed).toBe(true);
  });

  it("rejects a draft whose issuer identity does not match the configured signing identity", async () => {
    const draftPayload = makeDraftPayload("none");
    const invalidDraft = MajikLicenseFactory.createDraft({
      ...draftPayload,
      issuer: {
        ...draftPayload.issuer,
        signerId: "another-issuer-fingerprint",
      },
    });
    await expect(issuer.issue(invalidDraft)).rejects.toThrow(/configured identity/i);
  });

  it("rejects a recipient response that changes the issuer-signed payload", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: () => recipientKey,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    const draft = MajikLicenseFactory.createDraft(makeDraftPayload("all", binding));
    const pending = await issueEnrolled(draft);
    const mutated = factory.fromJSON({
      ...pending.document,
      payload: {
        ...pending.payload,
        entitlements: [],
      },
    });
    await expect(issuer.collectAcceptance(pending, mutated))
      .rejects.toThrow(/exact issuer-signed license payload/i);
  });

  it("rejects recipient responses with mismatched subject, purpose, license, or payload context", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    if (!binding) throw new Error("Expected a subject-001 acceptance-key binding");
    const pending = await issueEnrolled(
      MajikLicenseFactory.createDraft(makeDraftPayload("all", binding)),
    );
    const originalPending = JSON.stringify(pending.toJSON());
    const invalidResponses: Array<{
      readonly name: string;
      readonly options: AcceptanceResponseOptions;
    }> = [
      {
        name: "wrong subject claim",
        options: { statementOverrides: { subjectId: "subject-unauthorized" } },
      },
      {
        name: "wrong purpose claim",
        options: { statementOverrides: { purpose: "issue-license" } },
      },
      {
        name: "wrong signature domain",
        options: { signatureDomain: "MJKLIC-V1-OTHER-PURPOSE\0" },
      },
      {
        name: "wrong license claim",
        options: { statementOverrides: { licenseId: "license-other" } },
      },
      {
        name: "wrong payload digest",
        options: {
          statementOverrides: {
            payloadDigest: { algorithm: "sha3-512", value: "0".repeat(128) },
          },
        },
      },
    ];

    for (const variant of invalidResponses) {
      const response = await createAcceptanceResponse(pending, variant.options);
      await expect(issuer.collectAcceptance(pending, response), variant.name)
        .rejects.toThrow(/Recipient acceptance signature verification failed for subject subject-001/i);
      expect(JSON.stringify(pending.toJSON()), variant.name).toBe(originalPending);
    }
  });

  it("rejects a conflicting acceptance from the same stale pending base", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    if (!binding) throw new Error("Expected a subject-001 acceptance-key binding");
    const pending = await issueEnrolled(
      MajikLicenseFactory.createDraft(makeDraftPayload("all", binding)),
    );
    const firstAcceptedAt = new Date(Date.now() - 2_000).toISOString();
    const conflictingAcceptedAt = new Date(Date.now() - 1_000).toISOString();
    const firstResponse = await createAcceptanceResponse(pending, {
      acceptedAt: firstAcceptedAt,
    });
    const conflictingResponse = await createAcceptanceResponse(pending, {
      acceptedAt: conflictingAcceptedAt,
    });
    const collected = await issuer.collectAcceptance(pending, firstResponse);
    const collectedSnapshot = JSON.stringify(collected.toJSON());

    await expect(issuer.collectAcceptance(collected, conflictingResponse))
      .rejects.toThrow(/replace an existing issuer\/acceptance signature/i);
    expect(JSON.stringify(collected.toJSON())).toBe(collectedSnapshot);
  });

  it("rejects a recipient response whose acceptance signer is not in the issuer allowlist", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    if (!binding) throw new Error("Expected a subject-001 acceptance-key binding");
    const pending = await issueEnrolled(
      MajikLicenseFactory.createDraft(makeDraftPayload("all", binding)),
    );
    const response = await createAcceptanceResponse(pending);
    const outsiderKey = await createKey("MJKLIC unlisted acceptance signer");

    try {
      const envelope = response.document.proofs.signatureEnvelope;
      const signatures = envelope["signatures"];
      if (!Array.isArray(signatures)) throw new Error("Expected response signature array");
      const rewrittenSignatures: JsonValue[] = signatures.map((entry) => {
        if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
          throw new Error("Expected JSON object signature record");
        }
        return entry["signerId"] === recipientKey.fingerprint
          ? { ...entry, signerId: outsiderKey.fingerprint }
          : entry;
      });
      const unexpectedSignerResponse = factory.fromJSON({
        ...response.document,
        proofs: {
          ...response.document.proofs,
          signatureEnvelope: { ...envelope, signatures: rewrittenSignatures },
        },
      });

      await expect(issuer.collectAcceptance(pending, unexpectedSignerResponse)).rejects.toThrow();
    } finally {
      outsiderKey.lock();
    }
  });

});
