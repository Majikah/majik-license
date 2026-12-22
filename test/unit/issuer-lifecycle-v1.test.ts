import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MajikKey, type KeyId } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  MajikHash,
  MajikSignatureEnvelopeV2,
} from "@majikah/majik-signature";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { MJKLIC_V1_CBOR_OPTIONS, type CborValue } from "../../src/core/cbor/types.js";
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
  });
  return new MajikLicenseIssuer(service);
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
    const license = await issuer.issue(draft);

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

  it("issues a pending acceptance-enabled license, merges one verified recipient response, and finalizes", async () => {
    const keyProvider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await keyProvider.getSubjectKeyBindings("subject-001");
    expect(binding).toBeDefined();

    const draft = MajikLicenseFactory.createDraft(makeDraftPayload("all", binding));
    const pending = await issuer.issue(draft);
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
    const pending = await issuer.issue(draft);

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
      recoveryProfileId: "majik-key-v1",
      takeMnemonic: () => "one-time test recovery phrase",
      dispose: () => { disposed = true; },
    };
    const draft = MajikLicenseFactory.createDraft(makeDraftPayload("none"));
    const result = await issuer.issueWithGeneratedRecipientKey(draft, {
      subjectId: "subject-001",
      recipientKeyProvisioner: {
        generateRecipientKey: async () => ({
          publicKeyBinding: binding!,
          recoveryMaterial,
        }),
      },
    });

    expect(result.license.isFinalized).toBe(true);
    expect(result.publicKeyBinding).toEqual(binding);
    expect(result.license.payload.subjects[0]?.keyBindings).toContainEqual(binding);
    expect(JSON.stringify(result.license.toJSON())).not.toMatch(/one-time test recovery phrase/i);

    expect(result.recipientProvisioning.takeMnemonic()).toBe("one-time test recovery phrase");
    expect(() => result.recipientProvisioning.takeMnemonic()).toThrow(/only once/i);
    result.recipientProvisioning.dispose();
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
    const pending = await issuer.issue(draft);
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
});
