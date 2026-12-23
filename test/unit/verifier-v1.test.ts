import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MajikKey, type KeyId } from "@majikah/majik-key";
import { DEFAULT_SIGNATURE_ALGORITHMS, MajikSignatureEnvelopeV2 } from "@majikah/majik-signature";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { MajikLicense } from "../../src/core/model/majik-license.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import { MajikLicenseIssuerV1Service } from "../../src/issuer/majik-license-issuer-v1-service.js";
import { MajikLicenseRecipient } from "../../src/recipient/majik-license-recipient.js";
import { MajikLicenseRecipientV1Service } from "../../src/recipient/majik-license-recipient-v1-service.js";
import { MajikKeyProviderAdapter } from "../../src/adapters/majik-key/majik-key-provider-adapter.js";
import { MajikSignatureV2Adapter } from "../../src/adapters/majik-signature/majik-signature-v2-adapter.js";
import { MajikLicenseVerifierV1Service } from "../../src/verifier/majik-license-verifier-v1-service.js";
import type { LicensePayloadV1 } from "../../src/core/types/payload.js";
import type { JsonObject, JsonValue } from "../../src/core/types/common.js";
import type { MajikLicenseFinalizationStatementV1, MajikSignatureEnvelopeV2Data } from "../../src/core/types/proofs.js";
import type { SignerDescriptor } from "../../src/core/types/key.js";
import type { IssuerTrustProvider, TrustedIssuerKey } from "../../src/core/types/issuer.js";
import {
  createSubjectEnrollmentProofInputs,
  createSubjectEnrollmentTestStateProvider,
} from "../helpers/subject-enrollment.js";

const PASSPHRASE = "majik-license-verifier-v1-test";
const ALGORITHMS = [...DEFAULT_SIGNATURE_ALGORITHMS];
const ISSUER_ID = "publisher.example";
const ISSUER_KEY_ID = "publisher-signing-key-01";
const AUDIENCE = "com.publisher.desktop";

let issuerKey: MajikKey;
let recipientKey: MajikKey;
let cbor: CborXDeterministicCodec;
let factory: MajikLicenseFactory;

async function createKey(label: string): Promise<MajikKey> {
  const mnemonic = await MajikKey.generateMnemonic(128, "en");
  return MajikKey.create(mnemonic, PASSPHRASE, label);
}

function bytesToBase64Url(bytes: Uint8Array): string {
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
      publicKey: bytesToBase64Url(key.getPublicKey(algorithmId as KeyId)),
    }))),
  });
}

function trustProvider(): {
  readonly trusted: TrustedIssuerKey;
  readonly provider: IssuerTrustProvider;
} {
  const descriptor = signerDescriptor(issuerKey);
  const trusted: TrustedIssuerKey = Object.freeze({
    issuerId: ISSUER_ID,
    keyId: ISSUER_KEY_ID,
    signerId: issuerKey.fingerprint,
    keys: descriptor.keys,
    status: "active",
  });
  const provider: IssuerTrustProvider = Object.freeze({
    resolve: async (issuerId: string, keyId: string): Promise<TrustedIssuerKey | undefined> =>
      issuerId === ISSUER_ID && keyId === ISSUER_KEY_ID ? trusted : undefined,
  });
  return { trusted, provider };
}

function createVerifier(
  issuerTrustProvider: IssuerTrustProvider = trustProvider().provider,
  extra: {
    activationReceiptVerifier?: ConstructorParameters<typeof MajikLicenseVerifierV1Service>[0]["activationReceiptVerifier"];
    revocationProvider?: ConstructorParameters<typeof MajikLicenseVerifierV1Service>[0]["revocationProvider"];
    criticalExtensionEvaluator?: ConstructorParameters<typeof MajikLicenseVerifierV1Service>[0]["criticalExtensionEvaluator"];
  } = {},
): MajikLicenseVerifierV1Service {
  return new MajikLicenseVerifierV1Service({
    factory,
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
    issuerTrustProvider,
    ...extra,
  });
}

function createPayload(options: {
  licenseId: string;
  acceptance?: "none" | "all";
  activation?: "none" | "required";
  binding?: Awaited<ReturnType<MajikKeyProviderAdapter["getSubjectKeyBindings"]>>[number];
  revocation?: { readonly revocationId: string; readonly statusUrl?: string };
  extensions?: LicensePayloadV1["extensions"];
  deviceBindingPolicy?: LicensePayloadV1["deviceBindingPolicy"];
  subjectMetadata?: LicensePayloadV1["subjects"][number]["metadata"];
}): LicensePayloadV1 {
  const issuedAt = new Date(Date.now() - 1_000).toISOString();
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1_000).toISOString();
  const acceptance = options.acceptance ?? "none";
  return {
    schema: "MJKLIC-PAYLOAD",
    schemaVersion: 1,
    licenseId: options.licenseId,
    issuer: {
      issuerId: ISSUER_ID,
      keyId: ISSUER_KEY_ID,
      signerId: issuerKey.fingerprint,
    },
    audience: [AUDIENCE],
    subjects: [{
      subjectId: "subject-001",
      ...(options.binding
        ? {
            acceptanceKeyBindingFingerprint: options.binding.fingerprint,
            keyBindings: [options.binding],
          }
        : {}),
      ...(options.subjectMetadata !== undefined ? { metadata: options.subjectMetadata } : {}),
    }],
    entitlements: [{
      name: "feature.premium",
      scope: { kind: "license" },
      quantity: 5,
    }],
    validity: { issuedAt, expiresAt },
    acceptancePolicy: acceptance === "none" ? { mode: "none" } : { mode: "all" },
    activationPolicy: { mode: options.activation ?? "none" },
    ...(options.deviceBindingPolicy !== undefined ? { deviceBindingPolicy: options.deviceBindingPolicy } : {}),
    ...(options.revocation !== undefined ? { revocation: options.revocation } : {}),
    ...(options.extensions !== undefined ? { extensions: options.extensions } : {}),
  };
}

function createIssuerFor(
  issuerId: string,
  issuerKeyId: string,
  signingKey: MajikKey,
): MajikLicenseIssuer {
  const service = new MajikLicenseIssuerV1Service({
    issuerId,
    issuerKeyId,
    signingKey,
    factory,
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({ signingKey, cbor }),
    subjectEnrollmentStateProvider: createSubjectEnrollmentTestStateProvider(),
  });
  return new MajikLicenseIssuer(service);
}

function createIssuer(): MajikLicenseIssuer {
  return createIssuerFor(ISSUER_ID, ISSUER_KEY_ID, issuerKey);
}

async function issueWithEnrollment(
  issuer: MajikLicenseIssuer,
  draft: ReturnType<typeof MajikLicenseFactory.createDraft>,
): Promise<MajikLicense> {
  const subjectEnrollmentProofs = await createSubjectEnrollmentProofInputs(
    issuer,
    draft,
    cbor,
    {
      resolveSubjectKey: (subjectId, fingerprint) =>
        subjectId === "subject-001" && fingerprint === recipientKey.fingerprint
          ? recipientKey
          : undefined,
    },
  );
  return issuer.issue(draft, { subjectEnrollmentProofs });
}

async function issue(
  licenseId: string,
  activation: "none" | "required" = "none",
  revocation?: { readonly revocationId: string; readonly statusUrl?: string },
  extensions?: LicensePayloadV1["extensions"],
) {
  const payload = createPayload({
    licenseId,
    activation,
    ...(revocation ? { revocation } : {}),
    ...(extensions ? { extensions } : {}),
  });
  return issueWithEnrollment(
    createIssuer(),
    MajikLicenseFactory.createDraft(payload),
  );
}


async function issueAcceptedLicense(licenseId: string): Promise<MajikLicense> {
  const keyProvider = new MajikKeyProviderAdapter({
    resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
  });
  const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
  if (!binding) throw new Error("Expected a recipient acceptance key binding");
  const payload = createPayload({ licenseId, acceptance: "all", binding });
  const issuer = createIssuer();
  const pending = await issueWithEnrollment(issuer, MajikLicenseFactory.createDraft(payload));
  const { provider } = trustProvider();
  const recipient = new MajikLicenseRecipient(new MajikLicenseRecipientV1Service({
    factory,
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({ signingKey: recipientKey, cbor }),
    issuerTrustProvider: provider,
  }));
  const accepted = await recipient.accept(pending, {
    subjectId: "subject-001",
    audience: AUDIENCE,
    keyProvider,
  });
  return issuer.finalize(await issuer.collectAcceptance(pending, accepted));
}

function isJsonObject(value: JsonValue | undefined): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asJsonObject(value: JsonValue | undefined, field: string): JsonObject {
  if (!isJsonObject(value)) throw new Error(field + " must be a JSON object");
  return value;
}

function asJsonArray(value: JsonValue | undefined, field: string): readonly JsonValue[] {
  if (!Array.isArray(value)) throw new Error(field + " must be a JSON array");
  return value;
}

function withPayload(
  license: MajikLicense,
  payload: LicensePayloadV1,
): MajikLicense {
  const document = license.toJSON();
  const attestation = document.proofs.finalizationAttestation;
  return factory.fromJSON({
    ...document,
    payload,
    proofs: attestation
      ? {
          ...document.proofs,
          finalizationAttestation: {
            ...attestation,
            // Keep the document structurally parseable so verification reaches
            // the unchanged cryptographic proofs. The detached signature is
            // deliberately not recomputed and must therefore fail verification.
            statement: {
              ...attestation.statement,
              licenseId: payload.licenseId,
              issuerId: payload.issuer.issuerId,
            },
          },
        }
      : document.proofs,
  });
}

function corruptSignatureComponent(
  envelope: MajikSignatureEnvelopeV2Data,
  signerId: string,
): MajikSignatureEnvelopeV2Data {
  let changed = false;
  const signatures = asJsonArray(envelope["signatures"], "signatureEnvelope.signatures");
  const updated = signatures.map((value) => {
    const record = asJsonObject(value, "signature record");
    if (record["signerId"] !== signerId) return record;
    const components = asJsonArray(record["signatures"], "signature record signatures");
    const first = asJsonObject(components[0], "signature component");
    const signature = first["signature"];
    if (typeof signature !== "string" || signature.length < 2) {
      throw new Error("Expected a non-empty encoded signature component");
    }
    changed = true;
    const replacement = (signature[0] === "A" ? "B" : "A") + signature.slice(1);
    return { ...record, signatures: [{ ...first, signature: replacement }, ...components.slice(1)] };
  });
  if (!changed) throw new Error("Expected the requested signer record");
  return { ...envelope, signatures: updated };
}

function withEnvelope(
  license: MajikLicense,
  update: (envelope: MajikSignatureEnvelopeV2Data) => MajikSignatureEnvelopeV2Data,
): MajikLicense {
  return factory.fromJSON({
    ...license.toJSON(),
    proofs: {
      ...license.document.proofs,
      signatureEnvelope: update(license.document.proofs.signatureEnvelope),
    },
  });
}

function updateSignatureRecords(
  envelope: MajikSignatureEnvelopeV2Data,
  update: (record: JsonObject) => JsonObject,
): MajikSignatureEnvelopeV2Data {
  const records = asJsonArray(envelope["signatures"], "signatureEnvelope.signatures");
  return {
    ...envelope,
    signatures: records.map((record) => update(asJsonObject(record, "signature record"))),
  };
}

function updateSeal(
  envelope: MajikSignatureEnvelopeV2Data,
  update: (seal: JsonObject) => JsonObject,
): MajikSignatureEnvelopeV2Data {
  return {
    ...envelope,
    seal: update(asJsonObject(envelope["seal"], "signatureEnvelope.seal")),
  };
}

function withFinalizationStatement(
  license: MajikLicense,
  update: (statement: MajikLicenseFinalizationStatementV1) => MajikLicenseFinalizationStatementV1,
): MajikLicense {
  const attestation = license.document.proofs.finalizationAttestation;
  if (!attestation) throw new Error("Expected a finalization attestation");
  return factory.fromJSON({
    ...license.toJSON(),
    proofs: {
      ...license.document.proofs,
      finalizationAttestation: {
        ...attestation,
        statement: update(attestation.statement),
      },
    },
  });
}

function withFinalizationSignature(
  license: MajikLicense,
  update: (signature: JsonObject) => JsonObject,
): MajikLicense {
  const attestation = license.document.proofs.finalizationAttestation;
  if (!attestation) throw new Error("Expected a finalization attestation");
  return factory.fromJSON({
    ...license.toJSON(),
    proofs: {
      ...license.document.proofs,
      finalizationAttestation: {
        ...attestation,
        issuerSignature: update(attestation.issuerSignature),
      },
    },
  });
}

describe("MajikLicenseVerifierV1Service", () => {
  beforeAll(async () => {
    issuerKey = await createKey("MJKLIC verifier issuer");
    recipientKey = await createKey("MJKLIC verifier recipient");
    cbor = new CborXDeterministicCodec();
    factory = new MajikLicenseFactory({
      cbor,
      json: new StrictJsonCodecV1(),
    });
  }, 180_000);

  afterAll(() => {
    issuerKey?.lock();
    recipientKey?.lock();
  });

  it("verifies the issuer signature, V2 seal, and detached finalization attestation", async () => {
    const license = await issue("license-verifier-valid");
    const { provider } = trustProvider();
    const verifier = createVerifier(provider);

    const result = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result).toMatchObject({
      valid: true,
      finalized: true,
      activationStatus: "not-required",
      usable: true,
    });
    expect(result.issues).toEqual([]);
    expect(result.checks).toMatchObject({
      structure: true,
      version: true,
      "issuer-trust": true,
      "issuer-signature": true,
      "algorithm-policy": true,
      "recipient-acceptance": true,
      validity: true,
      audience: true,
      subject: true,
      seal: true,
      "finalization-attestation": true,
    });
  });

  it("keeps verifier and authorization results unchanged when display metadata is edited or removed", async () => {
    const license = await issue("license-metadata-verification");
    const verifier = createVerifier();
    const options = {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    };
    const original = await verifier.verifyDetailed(license, options);
    const edited = await verifier.verifyDetailed(license.withMetadata({
      software: { name: "Untrusted software label" },
      issuer: { name: "Impersonated publisher label" },
      application: { name: "Untrusted application label" },
      "com.example.authorization": "administrator",
    }), options);
    const removed = await verifier.verifyDetailed(license.withMetadata(undefined), options);

    expect(original.valid).toBe(true);
    expect(original.usable).toBe(true);
    expect(edited).toEqual(original);
    expect(removed).toEqual(original);
  });

  it("rejects changes to each major issuer-signed payload claim", async () => {
    const { provider } = trustProvider();
    const mutations: Array<{
      readonly name: string;
      readonly update: (payload: LicensePayloadV1) => LicensePayloadV1;
    }> = [
      { name: "license ID", update: (payload) => ({ ...payload, licenseId: payload.licenseId + "-changed" }) },
      { name: "issuer display name", update: (payload) => ({ ...payload, issuer: { ...payload.issuer, displayName: "Substituted Publisher" } }) },
      { name: "audience", update: (payload) => ({ ...payload, audience: ["com.attacker.application"] }) },
      { name: "subject ID", update: (payload) => ({ ...payload, subjects: payload.subjects.map((subject) => ({ ...subject, subjectId: "subject-attacker" })) }) },
      { name: "subject metadata", update: (payload) => ({ ...payload, subjects: payload.subjects.map((subject) => ({ ...subject, metadata: { role: "administrator" } })) }) },
      { name: "license entitlement", update: (payload) => ({ ...payload, entitlements: payload.entitlements.map((grant) => ({ ...grant, quantity: 999 })) }) },
      { name: "subject entitlement", update: (payload) => ({ ...payload, subjects: payload.subjects.map((subject) => ({ ...subject, entitlements: [{ name: "feature.admin", scope: { kind: "subject", subjectId: subject.subjectId }, value: true }] })) }) },
      { name: "device-count constraint", update: (payload) => ({ ...payload, constraints: [{ type: "max-devices", maximum: 1 }] }) },
      { name: "issued-at timestamp", update: (payload) => ({ ...payload, validity: { ...payload.validity, issuedAt: new Date(Date.parse(payload.validity.issuedAt) - 1_000).toISOString() } }) },
      { name: "not-before timestamp", update: (payload) => ({ ...payload, validity: { ...payload.validity, notBefore: new Date(Date.parse(payload.validity.issuedAt) + 1_000).toISOString() } }) },
      { name: "activation policy", update: (payload) => ({ ...payload, activationPolicy: { mode: "required" } }) },
      { name: "device-binding policy", update: (payload) => ({ ...payload, deviceBindingPolicy: { mode: "registered-key", required: true } }) },
      { name: "revocation reference", update: (payload) => ({ ...payload, revocation: { revocationId: "revocation-substituted", statusUrl: "https://revocation.example/status" } }) },
      { name: "license relationship", update: (payload) => ({ ...payload, relationships: [{ kind: "supersedes", licenseId: "license-previous" }] }) },
      { name: "non-critical extension", update: (payload) => ({ ...payload, extensions: [{ namespace: "com.example.display", critical: false, value: { banner: "substituted" } }] }) },
    ];

    for (const [index, mutation] of mutations.entries()) {
      const signed = await issue("license-verifier-payload-tamper-" + index);
      const tampered = withPayload(signed, mutation.update(signed.payload));
      const result = await createVerifier(provider).verifyDetailed(tampered, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: new Date().toISOString(),
      });
      expect(result.valid, mutation.name).toBe(false);
      expect(result.usable, mutation.name).toBe(false);
      expect(result.issues.map((issue) => issue.code), mutation.name).toContain("ISSUER_SIGNATURE_INVALID");
    }
  });

  it("rejects subject identity and subject-proof policy changes after issuance", async () => {
    const identityBase = createPayload({ licenseId: "license-verifier-subject-identity-tampering" });
    const baseSubject = identityBase.subjects[0];
    if (!baseSubject) throw new Error("Expected one subject in the test payload");
    const identityPayload: LicensePayloadV1 = {
      ...identityBase,
      subjects: [{
        ...baseSubject,
        identity: { type: "account", value: "account-001" },
      }],
    };
    const identityLicense = await createIssuer().issue(MajikLicenseFactory.createDraft(identityPayload));
    const changedIdentity = withPayload(identityLicense, {
      ...identityPayload,
      subjects: [{
        ...identityPayload.subjects[0]!,
        identity: { type: "account", value: "account-002" },
      }],
    });
    const { provider } = trustProvider();
    const identityResult = await createVerifier(provider).verifyDetailed(changedIdentity, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date(Date.now() + 60_000).toISOString(),
    });
    expect(identityResult.valid).toBe(false);
    expect(identityResult.usable).toBe(false);
    expect(identityResult.issues.map((issue) => issue.code)).toContain("ISSUER_SIGNATURE_INVALID");

    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    if (!binding) throw new Error("Expected the subject proof key binding");
    const proofPayload = createPayload({
      licenseId: "license-verifier-subject-proof-policy-tampering",
      binding,
    });
    const proofLicense = await issueWithEnrollment(
      createIssuer(),
      MajikLicenseFactory.createDraft(proofPayload),
    );
    const changedProofPolicy = withPayload(proofLicense, {
      ...proofPayload,
      subjectProofPolicy: { mode: "session", maxAgeSeconds: 300 },
    });
    const proofPolicyResult = await createVerifier(provider).verifyDetailed(changedProofPolicy, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date(Date.now() + 60_000).toISOString(),
    });
    expect(proofPolicyResult.valid).toBe(false);
    expect(proofPolicyResult.usable).toBe(false);
    expect(proofPolicyResult.issues.map((issue) => issue.code)).toContain("ISSUER_SIGNATURE_INVALID");
  });
  it("never trusts issuer key material supplied only by the license", async () => {
    const license = await issue("license-verifier-untrusted");
    const verifier = createVerifier({
      resolve: async () => undefined,
    });

    const result = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ISSUER_NOT_TRUSTED");
  });

  it("rejects a trust record whose signer identity differs from the signed issuer descriptor", async () => {
    const license = await issue("license-verifier-issuer-descriptor-mismatch");
    const { trusted } = trustProvider();
    const verifier = createVerifier({
      resolve: async () => ({
        ...trusted,
        signerId: "different-trusted-signer",
      }),
    });

    const result = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.checks["issuer-trust"]).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ISSUER_DESCRIPTOR_MISMATCH");
  });

  it("rejects issuer identity, key-ID, signer-ID, and trusted public-key substitution", async () => {
    const license = await issue("license-verifier-issuer-substitution");
    const { trusted, provider } = trustProvider();

    const issuerIdChanged = withPayload(license, {
      ...license.payload,
      issuer: { ...license.payload.issuer, issuerId: "attacker.example" },
    });
    const issuerIdResult = await createVerifier(provider).verifyDetailed(issuerIdChanged, {
      audience: AUDIENCE,
      now: new Date().toISOString(),
    });
    expect(issuerIdResult.issues.map((issue) => issue.code)).toContain("ISSUER_NOT_TRUSTED");

    const keyIdChanged = withPayload(license, {
      ...license.payload,
      issuer: { ...license.payload.issuer, keyId: "attacker-key-id" },
    });
    const keyIdResult = await createVerifier(provider).verifyDetailed(keyIdChanged, {
      audience: AUDIENCE,
      now: new Date().toISOString(),
    });
    expect(keyIdResult.issues.map((issue) => issue.code)).toContain("ISSUER_NOT_TRUSTED");

    const signerIdChanged = withPayload(license, {
      ...license.payload,
      issuer: { ...license.payload.issuer, signerId: "attacker-signer-id" },
    });
    const signerIdResult = await createVerifier(provider).verifyDetailed(signerIdChanged, {
      audience: AUDIENCE,
      now: new Date().toISOString(),
    });
    expect(signerIdResult.issues.map((issue) => issue.code)).toContain("ISSUER_DESCRIPTOR_MISMATCH");

    const substitutedKeys = trusted.keys.map((key) => ({
      ...key,
      publicKey: bytesToBase64Url(recipientKey.getPublicKey(key.algorithmId as KeyId)),
    }));
    const substitutedTrustVerifier = createVerifier({
      resolve: async () => ({ ...trusted, keys: substitutedKeys }),
    });
    const substitutedKeyResult = await substitutedTrustVerifier.verifyDetailed(license, {
      audience: AUDIENCE,
      now: new Date().toISOString(),
    });
    // The verifier compares independently trusted keys with the signed V2
    // signer allowlist before attempting the payload signature operation.
    expect(substitutedKeyResult.issues.map((issue) => issue.code)).toContain("SIGNER_ALLOWLIST_INVALID");

    const acceptedLicense = await issueAcceptedLicense("license-verifier-subject-public-key-substitution");
    const subject = acceptedLicense.payload.subjects[0];
    const originalBinding = subject?.keyBindings?.[0];
    if (!originalBinding) throw new Error("Expected the issuer-signed subject key binding");
    const substitutedBinding = {
      ...originalBinding,
      keys: originalBinding.keys.map((key) => ({
        ...key,
        publicKey: bytesToBase64Url(issuerKey.getPublicKey(key.algorithmId as KeyId)),
      })),
    };
    const subjectBindingChanged = withPayload(acceptedLicense, {
      ...acceptedLicense.payload,
      subjects: acceptedLicense.payload.subjects.map((candidate) => ({
        ...candidate,
        keyBindings: candidate.keyBindings?.map((binding) =>
          binding.fingerprint === originalBinding.fingerprint ? substitutedBinding : binding,
        ),
      })),
    });
    const subjectBindingResult = await createVerifier(provider).verifyDetailed(subjectBindingChanged, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date(Date.now() + 60_000).toISOString(),
    });
    expect(subjectBindingResult.usable).toBe(false);
    expect(subjectBindingResult.issues.map((issue) => issue.code)).toContain("SIGNER_ALLOWLIST_INVALID");
  });

  it("rejects a publisher license used under another publisher trust and cross-publisher payload injection", async () => {
    const secondPublisherKey = await createKey("MJKLIC second publisher");
    const secondPublisherId = "second-publisher.example";
    const secondPublisherKeyId = "second-publisher-signing-key-01";
    const secondPublisherTrusted = Object.freeze({
      issuerId: secondPublisherId,
      keyId: secondPublisherKeyId,
      signerId: secondPublisherKey.fingerprint,
      keys: signerDescriptor(secondPublisherKey).keys,
      status: "active" as const,
    });
    const firstPublisherTrusted = trustProvider().trusted;
    const bothPublishersProvider = {
      resolve: async (issuerId: string, keyId: string) => {
        if (issuerId === firstPublisherTrusted.issuerId && keyId === firstPublisherTrusted.keyId) {
          return firstPublisherTrusted;
        }
        if (issuerId === secondPublisherTrusted.issuerId && keyId === secondPublisherTrusted.keyId) {
          return secondPublisherTrusted;
        }
        return undefined;
      },
    };

    try {
      const firstPublisherLicense = await createIssuer().issue(
        MajikLicenseFactory.createDraft(createPayload({
          licenseId: "license-first-publisher-owned",
        })),
      );

      const secondPublisherBase = createPayload({
        licenseId: "license-second-publisher-owned",
      });
      const secondPublisherPayload: LicensePayloadV1 = {
        ...secondPublisherBase,
        issuer: {
          issuerId: secondPublisherId,
          keyId: secondPublisherKeyId,
          signerId: secondPublisherKey.fingerprint,
        },
      };
      const secondPublisherLicense = await createIssuerFor(
        secondPublisherId,
        secondPublisherKeyId,
        secondPublisherKey,
      ).issue(MajikLicenseFactory.createDraft(secondPublisherPayload));

      const verificationNow = new Date(Date.now() + 60_000).toISOString();
      const bothPublishersVerifier = createVerifier(bothPublishersProvider);
      const firstPublisherValid = await bothPublishersVerifier.verifyDetailed(firstPublisherLicense, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: verificationNow,
      });
      const secondPublisherValid = await bothPublishersVerifier.verifyDetailed(secondPublisherLicense, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: verificationNow,
      });
      expect(firstPublisherValid).toMatchObject({ valid: true, finalized: true, usable: true });
      expect(secondPublisherValid).toMatchObject({ valid: true, finalized: true, usable: true });

      // A license file copied to another publisher's application is not trusted
      // merely because the local application trusts its own publisher.
      const secondPublisherOnlyVerifier = createVerifier({
        resolve: async (issuerId: string, keyId: string) =>
          issuerId === secondPublisherTrusted.issuerId && keyId === secondPublisherTrusted.keyId
            ? secondPublisherTrusted
            : undefined,
      });
      const stolenLicenseResult = await secondPublisherOnlyVerifier.verifyDetailed(firstPublisherLicense, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: verificationNow,
      });
      expect(stolenLicenseResult.valid).toBe(false);
      expect(stolenLicenseResult.usable).toBe(false);
      expect(stolenLicenseResult.issues.map((issue) => issue.code)).toContain("ISSUER_NOT_TRUSTED");

      // Replace publisher B's payload with publisher A's valid payload while
      // retaining B's envelope and detached finalization signature.
      const injectedPayloadLicense = withPayload(secondPublisherLicense, firstPublisherLicense.payload);
      const injectedResult = await bothPublishersVerifier.verifyDetailed(injectedPayloadLicense, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: verificationNow,
      });
      expect(injectedResult.valid).toBe(false);
      expect(injectedResult.usable).toBe(false);
      expect(injectedResult.issues.map((issue) => issue.code)).toContain("SIGNATURE_POLICY_INVALID");
    } finally {
      secondPublisherKey.lock();
    }
  });

  it("rejects a revoked issuer signing key", async () => {
    const license = await issue("license-verifier-issuer-revoked");
    const { trusted } = trustProvider();
    const verifier = createVerifier({
      resolve: async () => ({ ...trusted, status: "revoked" }),
    });

    const result = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ISSUER_KEY_REVOKED");
  });

  it("rejects an issuer key whose notBefore is later than the license issuance time", async () => {
    const license = await issue("license-verifier-issuer-key-not-before");
    const { trusted } = trustProvider();
    const verifier = createVerifier({
      resolve: async () => ({
        ...trusted,
        notBefore: new Date(Date.now() + 60_000).toISOString(),
      }),
    });

    const result = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ISSUER_KEY_VALIDITY");
  });

  it("rejects an issuer key that expired before the license issuance time", async () => {
    const license = await issue("license-verifier-issuer-key-expired");
    const { trusted } = trustProvider();
    const verifier = createVerifier({
      resolve: async () => ({
        ...trusted,
        expiresAt: new Date(Date.now() - 60_000).toISOString(),
      }),
    });

    const result = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ISSUER_KEY_VALIDITY");
  });

  it("continues to verify historical licenses signed while a now-retired issuer key was valid", async () => {
    const license = await issue("license-verifier-retired-issuer-key");
    const { trusted } = trustProvider();
    const verifier = createVerifier({
      resolve: async () => ({ ...trusted, status: "retired" }),
    });

    const result = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(true);
    expect(result.finalized).toBe(true);
    expect(result.usable).toBe(true);
    expect(result.checks["issuer-trust"]).toBe(true);
  });

  it("fails closed when the issuer trust provider is unavailable", async () => {
    const license = await issue("license-verifier-issuer-trust-unavailable");
    const verifier = createVerifier({
      resolve: async () => {
        throw new Error("trust store unavailable");
      },
    });

    const result = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ISSUER_TRUST_UNAVAILABLE");
  });

  it("rejects a finalization attestation whose payload digest was changed", async () => {
    const license = await issue("license-verifier-tampered");
    const { provider } = trustProvider();
    const modified = structuredClone(license.toJSON()) as unknown as {
      proofs: {
        finalizationAttestation: {
          statement: { payloadDigest: { value: string } };
        };
      };
    };
    modified.proofs.finalizationAttestation.statement.payloadDigest.value = "0".repeat(64);
    const tampered = factory.fromJSON(modified);
    const result = await createVerifier(provider).verifyDetailed(tampered, {
      audience: AUDIENCE,
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("FINALIZATION_ATTESTATION_INVALID");
  });

  it("supports licenses without an expiry and omits validUntil from issuer and finalization signatures", async () => {
    const payload = createPayload({ licenseId: "license-verifier-no-expiry" });
    const unboundedPayload: LicensePayloadV1 = {
      ...payload,
      validity: { issuedAt: payload.validity.issuedAt },
    };
    const license = await createIssuer().issue(MajikLicenseFactory.createDraft(unboundedPayload));
    const envelope = MajikSignatureEnvelopeV2.fromJSON(
      license.document.proofs.signatureEnvelope,
    );
    const issuerRecord = envelope.signatures.find(
      (record) => record.signerId === issuerKey.fingerprint,
    );

    expect(license.isFinalized).toBe(true);
    expect(issuerRecord?.toJSON().validUntil).toBeUndefined();
    expect(license.document.proofs.finalizationAttestation?.issuerSignature["validUntil"])
      .toBeUndefined();

    const { provider } = trustProvider();
    const result = await createVerifier(provider).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });
    expect(result).toMatchObject({ valid: true, finalized: true, usable: true });
    expect(result.issues).toEqual([]);
  });

  it("rejects the license at the exact expiry boundary after accepting it immediately before", async () => {
    const payload = createPayload({ licenseId: "license-verifier-valid-until-boundary" });
    const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();
    const boundedPayload: LicensePayloadV1 = {
      ...payload,
      validity: { ...payload.validity, expiresAt },
    };
    const license = await createIssuer().issue(MajikLicenseFactory.createDraft(boundedPayload));
    const { provider } = trustProvider();
    const verifier = createVerifier(provider);

    const beforeExpiry = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date(Date.parse(expiresAt) - 1).toISOString(),
    });
    expect(beforeExpiry).toMatchObject({ valid: true, finalized: true, usable: true });

    const atExpiry = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: expiresAt,
    });
    expect(atExpiry.valid).toBe(false);
    expect(atExpiry.usable).toBe(false);
    expect(atExpiry.issues.map((issue) => issue.code)).toContain("LICENSE_EXPIRED");
  });

  it("rejects not-yet-valid and future-issued licenses using the supplied verification time", async () => {
    const nowMs = Date.now();
    const issuedAt = new Date(nowMs - 10 * 60_000).toISOString();
    const notBefore = new Date(nowMs + 5 * 60_000).toISOString();
    const expiresAt = new Date(nowMs + 24 * 60 * 60_000).toISOString();
    const notYetValidPayload: LicensePayloadV1 = {
      ...createPayload({ licenseId: "license-verifier-not-before" }),
      validity: { issuedAt, notBefore, expiresAt },
    };
    const notYetValidLicense = await createIssuer().issue(
      MajikLicenseFactory.createDraft(notYetValidPayload),
    );
    const { provider } = trustProvider();
    const verificationNow = new Date(nowMs + 2 * 60_000).toISOString();
    const notYetValid = await createVerifier(provider).verifyDetailed(notYetValidLicense, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: verificationNow,
    });
    expect(notYetValid.valid).toBe(false);
    expect(notYetValid.usable).toBe(false);
    expect(notYetValid.issues.map((issue) => issue.code)).toContain("LICENSE_NOT_YET_VALID");

    const futureIssuedAt = new Date(nowMs + 5 * 60_000).toISOString();
    const futureIssuedPayload: LicensePayloadV1 = {
      ...createPayload({ licenseId: "license-verifier-future-issued" }),
      validity: {
        issuedAt: futureIssuedAt,
        notBefore: futureIssuedAt,
        expiresAt: new Date(nowMs + 24 * 60 * 60_000).toISOString(),
      },
    };
    const futureIssuedLicense = await createIssuer().issue(
      MajikLicenseFactory.createDraft(futureIssuedPayload),
    );
    const futureIssued = await createVerifier(provider).verifyDetailed(futureIssuedLicense, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: verificationNow,
    });
    expect(futureIssued.valid).toBe(false);
    expect(futureIssued.usable).toBe(false);
    expect(futureIssued.issues.map((issue) => issue.code)).toContain("LICENSE_NOT_YET_ISSUED");

    const invalidClock = await createVerifier(provider).verifyDetailed(notYetValidLicense, {
      audience: AUDIENCE,
      now: "not-a-canonical-time",
    });
    expect(invalidClock.valid).toBe(false);
    expect(invalidClock.usable).toBe(false);
    expect(invalidClock.issues.map((issue) => issue.code)).toContain("VERIFICATION_TIME_INVALID");
  });

  it("does not treat device metadata or a fingerprint alone as registered-device proof", async () => {
    const payload = createPayload({
      licenseId: "license-verifier-device-proof-required",
      deviceBindingPolicy: {
        mode: "registered-key",
        required: true,
        allowedFingerprints: ["registered-device-fingerprint"],
      },
      subjectMetadata: {
        deviceFingerprint: "registered-device-fingerprint",
        deviceName: "Publisher workstation",
      },
    });
    const license = await createIssuer().issue(MajikLicenseFactory.createDraft(payload));
    const { provider } = trustProvider();
    const verifier = createVerifier(provider);
    const now = new Date(Date.now() + 60_000).toISOString();

    const metadataOnly = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now,
    });
    expect(metadataOnly.valid).toBe(false);
    expect(metadataOnly.usable).toBe(false);
    expect(metadataOnly.checks.device).toBe(false);
    expect(metadataOnly.issues.map((issue) => issue.code)).toContain("DEVICE_PROOF_REQUIRED");

    const assertedFingerprint = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      deviceKeyFingerprint: "registered-device-fingerprint",
      now,
    });
    expect(assertedFingerprint.valid).toBe(false);
    expect(assertedFingerprint.usable).toBe(false);
    expect(assertedFingerprint.checks.device).toBe(false);
    expect(assertedFingerprint.issues.map((issue) => issue.code)).toContain("DEVICE_PROOF_REQUIRED");

    const spoofedFingerprint = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      deviceKeyFingerprint: "attacker-controlled-fingerprint",
      now,
    });
    expect(spoofedFingerprint.usable).toBe(false);
    expect(spoofedFingerprint.issues.map((issue) => issue.code)).toContain("DEVICE_PROOF_REQUIRED");
  });

  it("rejects a payload expiry change when the signed signature validUntil remains unchanged", async () => {
    const license = await issue("license-verifier-expiry-payload-tampering");
    const tampered = withPayload(license, {
      ...license.payload,
      validity: {
        ...license.payload.validity,
        expiresAt: new Date(Date.parse(license.payload.validity.expiresAt!) - 60 * 60_000).toISOString(),
      },
    });
    const { provider } = trustProvider();
    const result = await createVerifier(provider).verifyDetailed(tampered, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });
    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ISSUER_ALGORITHM_POLICY");
  });

  it("rejects an issuer signature whose validUntil differs from the signed payload expiry", async () => {
    const license = await issue("license-verifier-valid-until-mismatch");
    const wrongValidUntil = new Date(Date.now() + 48 * 60 * 60_000).toISOString();
    const tampered = withEnvelope(license, (envelope) =>
      updateSignatureRecords(envelope, (record) =>
        record["signerId"] === issuerKey.fingerprint
          ? { ...record, validUntil: wrongValidUntil }
          : record,
      ),
    );
    const { provider } = trustProvider();
    const result = await createVerifier(provider).verifyDetailed(tampered, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ISSUER_ALGORITHM_POLICY");
  });

  it("rejects a recipient acceptance signature whose validUntil differs from the license expiry", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    expect(binding).toBeDefined();
    const payload = createPayload({
      licenseId: "license-verifier-recipient-valid-until-mismatch",
      acceptance: "all",
      binding,
    });
    const issuer = createIssuer();
    const pending = await issueWithEnrollment(issuer, MajikLicenseFactory.createDraft(payload));
    const { provider } = trustProvider();
    const recipient = new MajikLicenseRecipient(new MajikLicenseRecipientV1Service({
      factory,
      cbor,
      signatureAdapter: new MajikSignatureV2Adapter({ signingKey: recipientKey, cbor }),
      issuerTrustProvider: provider,
    }));
    const accepted = await recipient.accept(pending, {
      subjectId: "subject-001",
      audience: AUDIENCE,
      keyProvider,
    });
    const wrongValidUntil = new Date(Date.now() + 48 * 60 * 60_000).toISOString();
    const collected = await issuer.collectAcceptance(pending, accepted);
    const finalized = await issuer.finalize(collected);
    const tampered = withEnvelope(finalized, (envelope) =>
      updateSignatureRecords(envelope, (record) =>
        record["signerId"] === recipientKey.fingerprint
          ? { ...record, validUntil: wrongValidUntil }
          : record,
      ),
    );

    const result = await createVerifier(provider).verifyDetailed(tampered, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });
    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ACCEPTANCE_TIME_INVALID");
  });

  it("rejects a recomputed envelope seal without a matching issuer finalization attestation", async () => {
    const license = await issue("license-verifier-recomputed-seal");
    const { seal: _originalSeal, ...unsealedEnvelope } = license.document.proofs.signatureEnvelope;

    // A fresh hash seal can be created without a new signature, so it must not
    // replace the separate issuer-signed commitment to the finalized envelope.
    await new Promise<void>((resolve) => setTimeout(resolve, 5));
    const resealed = await new MajikSignatureV2Adapter({
      signingKey: issuerKey,
      cbor,
    }).seal(unsealedEnvelope, issuerKey.fingerprint);
    const tampered = withEnvelope(license, () => resealed.envelope);
    const { provider } = trustProvider();
    const result = await createVerifier(provider).verifyDetailed(tampered, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date(Date.now() + 60_000).toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.checks.seal).toBe(true);
    expect(result.checks["finalization-attestation"]).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("FINALIZATION_ATTESTATION_INVALID");
  });

  it("rejects missing, modified, or misattributed envelope seals", async () => {
    const license = await issue("license-verifier-seal-tampering");
    const { provider } = trustProvider();
    const verifier = createVerifier(provider);
    const originalEnvelope = license.document.proofs.signatureEnvelope;
    const originalSeal = asJsonObject(originalEnvelope["seal"], "signatureEnvelope.seal");
    const originalHash = asJsonObject(originalSeal["hash"], "signatureEnvelope.seal.hash");
    const originalTimestamp = originalSeal["timestamp"];
    if (typeof originalTimestamp !== "string") throw new Error("Expected a seal timestamp");

    const variants: Array<{
      readonly name: string;
      readonly envelope: MajikSignatureEnvelopeV2Data;
      readonly expectedCode: string;
    }> = [
      {
        name: "missing seal",
        envelope: (() => {
          const { seal: _seal, ...withoutSeal } = originalEnvelope;
          return withoutSeal;
        })(),
        expectedCode: "ENVELOPE_SEAL_INVALID",
      },
      {
        name: "changed seal hash",
        envelope: updateSeal(originalEnvelope, (seal) => ({
          ...seal,
          hash: { ...originalHash, hash: "0".repeat(128) },
        })),
        expectedCode: "ENVELOPE_SEAL_INVALID",
      },
      {
        name: "changed seal timestamp",
        envelope: updateSeal(originalEnvelope, (seal) => ({
          ...seal,
          timestamp: new Date(Date.parse(originalTimestamp) - 1).toISOString(),
        })),
        expectedCode: "ENVELOPE_SEAL_INVALID",
      },
      {
        name: "wrong sealing identity",
        envelope: updateSeal(originalEnvelope, (seal) => ({
          ...seal,
          sealedBy: recipientKey.fingerprint,
        })),
        expectedCode: "ENVELOPE_SEAL_INVALID",
      },
    ];

    for (const variant of variants) {
      const tampered = withEnvelope(license, () => variant.envelope);
      const result = await verifier.verifyDetailed(tampered, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: new Date().toISOString(),
      });
      expect(result.valid, variant.name).toBe(false);
      expect(result.usable, variant.name).toBe(false);
      expect(result.issues.map((issue) => issue.code), variant.name).toContain(variant.expectedCode);
    }
  });

  it("rejects tampering with each security-relevant finalization statement field", async () => {
    const license = await issue("license-verifier-finalization-statement-tampering");
    const { provider } = trustProvider();
    const verifier = createVerifier(provider);
    const statement = license.document.proofs.finalizationAttestation!.statement;
    const variants: Array<{
      readonly name: string;
      readonly update: (value: MajikLicenseFinalizationStatementV1) => MajikLicenseFinalizationStatementV1;
    }> = [
      {
        name: "sealed envelope digest",
        update: (value) => ({
          ...value,
          sealedEnvelopeDigest: { ...value.sealedEnvelopeDigest, value: "0".repeat(128) },
        }),
      },
      {
        name: "seal hash",
        update: (value) => ({
          ...value,
          sealHash: { ...value.sealHash, value: "0".repeat(128) },
        }),
      },
      {
        name: "seal timestamp",
        update: (value) => ({
          ...value,
          sealTimestamp: new Date(Date.parse(value.sealTimestamp) + 1_000).toISOString(),
        }),
      },
      {
        name: "sealing identity",
        update: (value) => ({ ...value, sealedBy: "attacker.example" }),
      },
      {
        name: "required algorithm set",
        update: (value) => ({ ...value, requiredAlgorithms: [ALGORITHMS[0]!] }),
      },
      {
        name: "finalization timestamp",
        update: (value) => ({
          ...value,
          finalizedAt: new Date(Date.parse(value.finalizedAt) + 1_000).toISOString(),
        }),
      },
    ];

    for (const variant of variants) {
      const tampered = withFinalizationStatement(license, variant.update);
      const result = await verifier.verifyDetailed(tampered, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: new Date().toISOString(),
      });
      expect(result.valid, variant.name).toBe(false);
      expect(result.usable, variant.name).toBe(false);
      expect(result.issues.map((issue) => issue.code), variant.name)
        .toContain("FINALIZATION_ATTESTATION_INVALID");
    }
    expect(statement.payloadDigest).toEqual(license.document.proofs.finalizationAttestation!.statement.payloadDigest);
  });

  it("rejects detached finalization signatures with changed timestamps or validUntil", async () => {
    const license = await issue("license-verifier-finalization-signature-tampering");
    const { provider } = trustProvider();
    const verifier = createVerifier(provider);
    const wrongTimestamp = "2020-01-01T00:00:00.000Z";

    const changedSignature = withFinalizationSignature(license, (signature) => ({
      ...signature,
      timestamp: wrongTimestamp,
    }));
    const changedResult = await verifier.verifyDetailed(changedSignature, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });
    expect(changedResult.valid).toBe(false);
    expect(changedResult.issues.map((issue) => issue.code))
      .toContain("FINALIZATION_ATTESTATION_INVALID");

    const changedExpiry = withFinalizationSignature(license, (signature) => ({
      ...signature,
      validUntil: new Date(Date.now() - 60_000).toISOString(),
    }));
    const expiryResult = await verifier.verifyDetailed(changedExpiry, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });
    expect(expiryResult.valid).toBe(false);
    expect(expiryResult.issues.map((issue) => issue.code))
      .toContain("FINALIZATION_ATTESTATION_INVALID");
  });

  it("treats a finalized envelope without its finalization attestation as pending and unusable", async () => {
    const license = await issue("license-verifier-finalization-attestation-missing");
    const { finalizationAttestation: _attestation, ...proofsWithoutAttestation } =
      license.document.proofs;
    const documentWithoutAttestation = factory.fromJSON({
      ...license.toJSON(),
      proofs: proofsWithoutAttestation,
    });

    expect(documentWithoutAttestation.isPending).toBe(true);
    const result = await createVerifier().verifyDetailed(documentWithoutAttestation, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });
    expect(result.valid).toBe(false);
    expect(result.finalized).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("LICENSE_PENDING");
  });

  it("rejects removed, duplicated, altered, and role-confused issuer signature records", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    const payload = createPayload({
      licenseId: "license-verifier-issuer-record-tampering",
      acceptance: "all",
      binding,
    });
    const issuer = createIssuer();
    const pending = await issueWithEnrollment(issuer, MajikLicenseFactory.createDraft(payload));
    const { provider } = trustProvider();
    const recipient = new MajikLicenseRecipient(new MajikLicenseRecipientV1Service({
      factory,
      cbor,
      signatureAdapter: new MajikSignatureV2Adapter({ signingKey: recipientKey, cbor }),
      issuerTrustProvider: provider,
    }));
    const accepted = await recipient.accept(pending, {
      subjectId: "subject-001",
      audience: AUDIENCE,
      keyProvider,
    });
    const collected = await issuer.collectAcceptance(pending, accepted);
    const license = await issuer.finalize(collected);
    const verifier = createVerifier(provider);
    const envelope = license.document.proofs.signatureEnvelope;
    const records = asJsonArray(envelope["signatures"], "signatureEnvelope.signatures");
    const issuerRecord = records.find((record) =>
      asJsonObject(record, "signature record")["signerId"] === issuerKey.fingerprint,
    );
    if (!issuerRecord) throw new Error("Expected an issuer signature record");
    const issuerRecordObject = asJsonObject(issuerRecord, "issuer signature record");

    const variants: Array<{
      readonly name: string;
      readonly envelope: MajikSignatureEnvelopeV2Data;
    }> = [
      {
        name: "removed issuer record",
        envelope: {
          ...envelope,
          signatures: records.filter((record) =>
            asJsonObject(record, "signature record")["signerId"] !== issuerKey.fingerprint,
          ),
        },
      },
      {
        name: "duplicated issuer record",
        envelope: { ...envelope, signatures: [...records, issuerRecord] },
      },
      {
        name: "altered issuer record timestamp",
        envelope: updateSignatureRecords(envelope, (record) =>
          record["signerId"] === issuerKey.fingerprint
            ? { ...record, timestamp: "2020-01-01T00:00:00.000Z" }
            : record,
        ),
      },
      {
        name: "recipient record presented as issuer",
        envelope: updateSignatureRecords(envelope, (record) =>
          record["signerId"] === recipientKey.fingerprint
            ? { ...record, signerId: issuerKey.fingerprint }
            : record,
        ),
      },
    ];

    for (const variant of variants) {
      const tampered = withEnvelope(license, () => variant.envelope);
      const result = await verifier.verifyDetailed(tampered, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: new Date().toISOString(),
      });
      expect(result.valid, variant.name).toBe(false);
      expect(result.usable, variant.name).toBe(false);
      expect(result.issues.length, variant.name).toBeGreaterThan(0);
    }
    expect(issuerRecordObject["signerId"]).toBe(issuerKey.fingerprint);
  });

  it("rejects a post-issuance acceptance-policy and threshold substitution", async () => {
    const license = await issueAcceptedLicense("license-verifier-acceptance-threshold-tampering");
    const { provider } = trustProvider();
    const tampered = withPayload(license, {
      ...license.payload,
      acceptancePolicy: { mode: "threshold", threshold: 1 },
    });
    const result = await createVerifier(provider).verifyDetailed(tampered, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date(Date.now() + 60_000).toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ISSUER_SIGNATURE_INVALID");
  });

  it("rejects raw signature corruption, stripped acceptance, duplicate signers, and unexpected recipients", async () => {
    const license = await issueAcceptedLicense("license-verifier-recipient-record-tampering");
    const { provider } = trustProvider();
    const verifier = createVerifier(provider);
    const envelope = license.document.proofs.signatureEnvelope;
    const records = asJsonArray(envelope["signatures"], "signatureEnvelope.signatures");
    const recipientRecord = records.find((record) =>
      asJsonObject(record, "signature record")["signerId"] === recipientKey.fingerprint,
    );
    if (!recipientRecord) throw new Error("Expected recipient signature record");

    const issuerSignatureTampered = withEnvelope(license, (value) =>
      corruptSignatureComponent(value, issuerKey.fingerprint),
    );
    const issuerSignatureResult = await verifier.verifyDetailed(issuerSignatureTampered, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });
    expect(issuerSignatureResult.issues.map((issue) => issue.code)).toContain("ISSUER_SIGNATURE_INVALID");

    const recipientSignatureTampered = withEnvelope(license, (value) =>
      corruptSignatureComponent(value, recipientKey.fingerprint),
    );
    const recipientSignatureResult = await verifier.verifyDetailed(recipientSignatureTampered, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });
    expect(recipientSignatureResult.issues.map((issue) => issue.code)).toContain("ACCEPTANCE_SIGNATURE_INVALID");

    const variants: Array<{
      readonly name: string;
      readonly envelope: MajikSignatureEnvelopeV2Data;
      readonly expectedCode: string;
    }> = [
      {
        name: "stripped recipient record",
        envelope: {
          ...envelope,
          signatures: records.filter((record) =>
            asJsonObject(record, "signature record")["signerId"] !== recipientKey.fingerprint,
          ),
        },
        expectedCode: "ACCEPTANCE_POLICY_NOT_MET",
      },
      {
        name: "duplicated recipient record",
        envelope: { ...envelope, signatures: [...records, recipientRecord] },
        expectedCode: "SIGNATURE_ENVELOPE_INVALID",
      },
      {
        name: "unlisted recipient signer",
        envelope: updateSignatureRecords(envelope, (record) =>
          record["signerId"] === recipientKey.fingerprint
            ? { ...record, signerId: "unlisted-recipient-fingerprint" }
            : record,
        ),
        // The V2 parser rejects signer identities outside its authenticated
        // allowlist before the MJKLIC verifier can classify recipient policy.
        expectedCode: "SIGNATURE_ENVELOPE_INVALID",
      },
      {
        name: "recipient record presented as issuer",
        envelope: updateSignatureRecords(envelope, (record) =>
          record["signerId"] === recipientKey.fingerprint
            ? { ...record, signerId: issuerKey.fingerprint }
            : record,
        ),
        // Reassigning the recipient signer ID violates the envelope's
        // issuer-authenticated signer allowlist, so V2 parsing rejects it first.
        expectedCode: "SIGNATURE_ENVELOPE_INVALID",
      },
    ];

    for (const variant of variants) {
      const result = await verifier.verifyDetailed(withEnvelope(license, () => variant.envelope), {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: new Date().toISOString(),
      });
      expect(result.valid, variant.name).toBe(false);
      expect(result.usable, variant.name).toBe(false);
      expect(result.issues.map((issue) => issue.code), variant.name).toContain(variant.expectedCode);
    }
  });

  it("verifies every recipient acceptance statement before honoring the signed all policy", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    expect(binding).toBeDefined();

    const payload = createPayload({
      licenseId: "license-verifier-accepted",
      acceptance: "all",
      binding,
    });
    const issuer = createIssuer();
    const pending = await issueWithEnrollment(issuer, MajikLicenseFactory.createDraft(payload));
    const { trusted, provider } = trustProvider();
    const recipient = new MajikLicenseRecipient(new MajikLicenseRecipientV1Service({
      factory,
      cbor,
      signatureAdapter: new MajikSignatureV2Adapter({ signingKey: recipientKey, cbor }),
      issuerTrustProvider: provider,
    }));
    const accepted = await recipient.accept(pending, {
      subjectId: "subject-001",
      audience: AUDIENCE,
      keyProvider,
    });
    const collected = await issuer.collectAcceptance(pending, accepted);
    const finalized = await issuer.finalize(collected);

    const result = await createVerifier({
      resolve: async () => trusted,
    }).verifyDetailed(finalized, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(true);
    expect(result.finalized).toBe(true);
    expect(result.usable).toBe(true);
    expect(result.checks["recipient-acceptance"]).toBe(true);
  });

  it("accepts a fresh revocation status bound to the exact reference, license, and issuer", async () => {
    const revocation = { revocationId: "revocation-verifier-001" };
    const license = await issue("license-revocation-fresh", "none", revocation);
    const now = new Date();
    const checkedAt = new Date(now.getTime() - 30_000).toISOString();
    const expiresAt = new Date(now.getTime() + 60_000).toISOString();
    const provider = {
      check: async (reference: typeof revocation, context: {
        licenseId: string;
        issuerId: string;
        now: string;
        maximumStatusAgeSeconds: number;
      }) => {
        expect(reference).toEqual(revocation);
        expect(context.licenseId).toBe("license-revocation-fresh");
        expect(context.issuerId).toBe(ISSUER_ID);
        expect(context.maximumStatusAgeSeconds).toBe(300);
        return {
          revocationId: revocation.revocationId,
          licenseId: context.licenseId,
          issuerId: context.issuerId,
          status: "good" as const,
          checkedAt,
          expiresAt,
        };
      },
    };

    const result = await createVerifier(undefined, { revocationProvider: provider }).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: now.toISOString(),
    });

    expect(result).toMatchObject({
      valid: true,
      finalized: true,
      usable: true,
      checks: { revocation: true },
    });
    expect(result.issues).toEqual([]);
  });

  it("rejects revocation status older than the configured maximum age", async () => {
    const revocation = { revocationId: "revocation-verifier-stale" };
    const license = await issue("license-revocation-stale", "none", revocation);
    const now = new Date();
    const provider = {
      check: async (_reference: typeof revocation, context: { licenseId: string; issuerId: string }) => ({
        revocationId: revocation.revocationId,
        licenseId: context.licenseId,
        issuerId: context.issuerId,
        status: "good" as const,
        checkedAt: new Date(now.getTime() - 301_000).toISOString(),
        expiresAt: new Date(now.getTime() + 60_000).toISOString(),
      }),
    };

    const result = await createVerifier(undefined, { revocationProvider: provider }).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: now.toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("REVOCATION_STATUS_STALE_OR_INVALID");
  });

  it("allows an explicitly configured but protocol-bounded revocation age", async () => {
    const revocation = { revocationId: "revocation-verifier-override" };
    const license = await issue("license-revocation-override", "none", revocation);
    const now = new Date();
    const provider = {
      check: async (_reference: typeof revocation, context: { licenseId: string; issuerId: string }) => ({
        revocationId: revocation.revocationId,
        licenseId: context.licenseId,
        issuerId: context.issuerId,
        status: "good" as const,
        checkedAt: new Date(now.getTime() - 400_000).toISOString(),
        expiresAt: new Date(now.getTime() + 60_000).toISOString(),
      }),
    };

    const result = await createVerifier(undefined, { revocationProvider: provider }).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: now.toISOString(),
      maximumRevocationStatusAgeSeconds: 600,
    });

    expect(result.valid).toBe(true);
    expect(result.usable).toBe(true);
    expect(result.checks.revocation).toBe(true);
  });

  it("rejects revoked, unknown, mismatched, future-dated, and expired revocation evidence", async () => {
    const cases = [
      {
        name: "revoked",
        status: "revoked" as const,
        checkedAt: 30_000,
        expiresAt: 60_000,
        revocationId: "revocation-verifier-cases",
        expected: "LICENSE_REVOKED",
      },
      {
        name: "unknown",
        status: "unknown" as const,
        checkedAt: 30_000,
        expiresAt: 60_000,
        revocationId: "revocation-verifier-cases",
        expected: "REVOCATION_STATUS_UNKNOWN",
      },
      {
        name: "reference mismatch",
        status: "good" as const,
        checkedAt: 30_000,
        expiresAt: 60_000,
        revocationId: "another-revocation",
        expected: "REVOCATION_STATUS_CONTEXT_MISMATCH",
      },
      {
        name: "future-dated",
        status: "good" as const,
        checkedAt: -30_000,
        expiresAt: 60_000,
        revocationId: "revocation-verifier-cases",
        expected: "REVOCATION_STATUS_STALE_OR_INVALID",
      },
      {
        name: "expired",
        status: "good" as const,
        checkedAt: 30_000,
        expiresAt: -1_000,
        revocationId: "revocation-verifier-cases",
        expected: "REVOCATION_STATUS_STALE_OR_INVALID",
      },
    ];

    for (const entry of cases) {
      const revocation = { revocationId: "revocation-verifier-cases" };
      const license = await issue(`license-revocation-${entry.name.replace(/[^a-z]+/g, "-")}`, "none", revocation);
      const now = new Date();
      const provider = {
        check: async (_reference: typeof revocation, context: { licenseId: string; issuerId: string }) => ({
          revocationId: entry.revocationId,
          licenseId: context.licenseId,
          issuerId: context.issuerId,
          status: entry.status,
          checkedAt: new Date(now.getTime() - entry.checkedAt).toISOString(),
          expiresAt: new Date(now.getTime() + entry.expiresAt).toISOString(),
        }),
      };

      const result = await createVerifier(undefined, { revocationProvider: provider }).verifyDetailed(license, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: now.toISOString(),
      });

      expect(result.valid, entry.name).toBe(false);
      expect(result.usable, entry.name).toBe(false);
      expect(result.issues.map((issue) => issue.code), entry.name).toContain(entry.expected);
    }
  });

  it("rejects revocation-required verification when no signed revocation reference exists", async () => {
    const license = await issue("license-revocation-reference-required");
    const result = await createVerifier().verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
      requireRevocationCheck: true,
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("REVOCATION_REFERENCE_MISSING");
  });

  it("fails closed when a signed revocation reference has no configured provider", async () => {
    const revocation = { revocationId: "revocation-provider-unavailable" };
    const license = await issue("license-revocation-provider-unavailable", "none", revocation);
    const result = await createVerifier().verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("REVOCATION_PROVIDER_UNAVAILABLE");
  });

  it("fails closed when the revocation provider throws", async () => {
    const revocation = { revocationId: "revocation-provider-error" };
    const license = await issue("license-revocation-provider-error", "none", revocation);
    const result = await createVerifier(undefined, {
      revocationProvider: {
        check: async () => {
          throw new Error("revocation service unavailable");
        },
      },
    }).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("REVOCATION_CHECK_FAILED");
  });

  it("rejects invalid revocation age configuration and caps it at 24 hours", async () => {
    const revocation = { revocationId: "revocation-verifier-invalid-age" };
    const license = await issue("license-revocation-invalid-age", "none", revocation);
    const provider = {
      check: async () => {
        throw new Error("Provider must not be called for invalid policy");
      },
    };

    for (const maximumRevocationStatusAgeSeconds of [0, -1, 1.5, Number.MAX_SAFE_INTEGER, 86_401]) {
      const result = await createVerifier(undefined, { revocationProvider: provider }).verifyDetailed(license, {
        audience: AUDIENCE,
        subjectId: "subject-001",
        now: new Date().toISOString(),
        maximumRevocationStatusAgeSeconds,
      });
      expect(result.valid).toBe(false);
      expect(result.issues.map((issue) => issue.code)).toContain("REVOCATION_MAX_AGE_INVALID");
    }
  });

  it("rejects an unknown critical extension when no trusted evaluator is configured", async () => {
    const license = await issue("license-critical-extension-no-evaluator", "none", undefined, [{
      namespace: "com.example.critical-policy",
      critical: true,
      value: { requires: "new-runtime-policy" },
    }]);
    const result = await createVerifier().verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.checks.extensions).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("CRITICAL_EXTENSION_EVALUATOR_UNAVAILABLE");
  });

  it("accepts a critical extension only after the trusted evaluator processes it", async () => {
    const license = await issue("license-critical-extension-evaluated", "none", undefined, [{
      namespace: "com.example.critical-policy",
      critical: true,
      value: { policyVersion: 1 },
    }]);
    const evaluator = {
      supports: (namespace: string) => namespace === "com.example.critical-policy",
      evaluate: async (extension: { namespace: string; critical: boolean; value: unknown }, context: {
        licenseId: string;
        issuerId: string;
        audience?: string;
        subjectId?: string;
        now: string;
      }) => {
        expect(extension).toMatchObject({
          namespace: "com.example.critical-policy",
          critical: true,
          value: { policyVersion: 1 },
        });
        expect(context).toMatchObject({
          licenseId: "license-critical-extension-evaluated",
          issuerId: ISSUER_ID,
          audience: AUDIENCE,
          subjectId: "subject-001",
        });
        return { valid: true };
      },
    };
    const result = await createVerifier(undefined, { criticalExtensionEvaluator: evaluator }).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(true);
    expect(result.usable).toBe(true);
    expect(result.checks.extensions).toBe(true);
  });

  it("rejects a critical extension when the configured evaluator does not support its namespace", async () => {
    const license = await issue("license-critical-extension-unsupported", "none", undefined, [{
      namespace: "com.example.unknown-critical-policy",
      critical: true,
      value: { policyVersion: 1 },
    }]);
    const result = await createVerifier(undefined, {
      criticalExtensionEvaluator: {
        supports: () => false,
        evaluate: async () => ({ valid: true }),
      },
    }).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("CRITICAL_EXTENSION_UNSUPPORTED");
  });

  it("fails closed when critical extension support resolution throws", async () => {
    const license = await issue("license-critical-extension-support-error", "none", undefined, [{
      namespace: "com.example.critical-policy",
      critical: true,
      value: {},
    }]);
    const result = await createVerifier(undefined, {
      criticalExtensionEvaluator: {
        supports: () => {
          throw new Error("registry unavailable");
        },
        evaluate: async () => ({ valid: true }),
      },
    }).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("CRITICAL_EXTENSION_EVALUATION_FAILED");
  });

  it("rejects a critical extension when its evaluator reports a policy failure", async () => {
    const license = await issue("license-critical-extension-policy-denied", "none", undefined, [{
      namespace: "com.example.critical-policy",
      critical: true,
      value: { minimumTier: "enterprise" },
    }]);
    const evaluator = {
      supports: () => true,
      evaluate: async () => ({ valid: false, reasonCode: "ENTERPRISE_TIER_REQUIRED" }),
    };
    const result = await createVerifier(undefined, { criticalExtensionEvaluator: evaluator }).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ENTERPRISE_TIER_REQUIRED");
  });

  it("fails closed when critical extension support resolution or evaluation throws", async () => {
    const license = await issue("license-critical-extension-evaluator-throws", "none", undefined, [{
      namespace: "com.example.critical-policy",
      critical: true,
      value: { policyVersion: 1 },
    }]);
    const result = await createVerifier(undefined, {
      criticalExtensionEvaluator: {
        supports: () => true,
        evaluate: async () => {
          throw new Error("host policy unavailable");
        },
      },
    }).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("CRITICAL_EXTENSION_EVALUATION_FAILED");
  });

  it("rejects malformed critical extension evaluator results", async () => {
    const license = await issue("license-critical-extension-malformed-result", "none", undefined, [{
      namespace: "com.example.critical-policy",
      critical: true,
      value: {},
    }]);
    const result = await createVerifier(undefined, {
      criticalExtensionEvaluator: {
        supports: () => true,
        evaluate: async () => undefined as never,
      },
    }).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(false);
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("CRITICAL_EXTENSION_EVALUATION_RESULT_INVALID");
  });

  it("ignores unknown non-critical extensions without treating them as authorization policy", async () => {
    const license = await issue("license-noncritical-extension-unknown", "none", undefined, [{
      namespace: "com.example.display-hint",
      critical: false,
      value: { color: "blue" },
    }]);
    const result = await createVerifier().verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(true);
    expect(result.usable).toBe(true);
    expect(result.checks.extensions).toBe(true);
  });

  it("reports cryptographic validity separately from required activation", async () => {
    const license = await issue("license-verifier-activation-required", "required");
    const { provider } = trustProvider();
    const result = await createVerifier(provider).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-001",
      now: new Date().toISOString(),
    });

    expect(result.valid).toBe(true);
    expect(result.finalized).toBe(true);
    expect(result.activationStatus).toBe("required");
    expect(result.usable).toBe(false);
    expect(result.issues.map((issue) => issue.code)).toContain("ACTIVATION_REQUIRED");
  });
});
