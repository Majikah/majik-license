import { describe, expect, it, vi } from "vitest";
import { MajikLicenseAuthorizationError, MajikLicenseConfigurationError, MajikLicenseInputError, MajikLicensePolicyError } from "../../src/core/errors/index.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { MajikLicenseDraft } from "../../src/core/model/majik-license-draft.js";
import { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import { MajikLicenseRecipient } from "../../src/recipient/majik-license-recipient.js";
import {
  createFinalizedDocument,
  createFinalizedLicense,
  createLicenseCodecs,
  createPendingDocument,
  createPendingLicense,
} from "../fixtures/license.js";

const createProvisioningBinding = (fingerprint: string) => ({
  fingerprint,
  keys: [{
    keyId: "ed25519",
    algorithmId: "classic:ed25519",
    encoding: "base64url" as const,
    publicKey: "YWJj",
  }],
});

const createProvisionedFinalizedLicense = (keyFingerprint: string) => {
  const document = createFinalizedDocument("required");
  const draftPayload = createDraftPayload();
  return new MajikLicenseFactory(createLicenseCodecs()).fromJSON({
    ...document,
    payload: {
      ...draftPayload,
      subjects: draftPayload.subjects.map((subject) => ({
        ...subject,
        keyBindings: [createProvisioningBinding(keyFingerprint)],
      })),
    },
  });
};

const createProvisioningMaterial = (keyFingerprint = "provisioned-key-fingerprint") => ({
  keyFingerprint,
  recoveryProfileId: "majik-key-recovery-v1-test",
  mnemonicLanguage: "en",
  entropyBits: 128 as const,
  wordCount: 12 as const,
  takeMnemonic: vi.fn(() => "TEST-ONLY-NOT-A-REAL-RECOVERY-PHRASE"),
  dispose: vi.fn(),
});

const createDraftPayload = () => ({
  schema: "MJKLIC-PAYLOAD",
  schemaVersion: 1,
  licenseId: "license-001",
  issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
  audience: ["com.publisher.desktop"],
  subjects: [{ subjectId: "subject-001" }],
  entitlements: [{
    name: "feature.premium",
    scope: { kind: "license" },
    quantity: 5,
  }],
  validity: { issuedAt: "2026-01-01T00:00:00.000Z" },
  acceptancePolicy: { mode: "none" },
  activationPolicy: { mode: "required" },
});

const keyProvider = {
  getSubjectKeyBindings: vi.fn(async () => []),
  sign: vi.fn(async () => []),
};

describe("MajikLicenseIssuer facade", () => {
  it("accepts only a validated MajikLicenseDraft", async () => {
    const license = createPendingLicense();
    const issue = vi.fn(async () => license);
    const issuer = new MajikLicenseIssuer({
      issue,
      issueWithGeneratedRecipientKey: vi.fn(),
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });

    const draft = MajikLicenseDraft.create({
      schema: "MJKLIC-PAYLOAD",
      schemaVersion: 1,
      licenseId: "license-001",
      issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
      audience: ["com.publisher.desktop"],
      subjects: [{ subjectId: "subject-001" }],
      entitlements: [],
      validity: { issuedAt: "2026-01-01T00:00:00.000Z" },
      acceptancePolicy: { mode: "none" },
      activationPolicy: { mode: "none" },
    });
    expect(await issuer.issue(draft)).toBe(license);
    expect(issue).toHaveBeenCalledWith(draft, undefined);
    expect(() => issuer.issue({} as never)).toThrow(MajikLicenseInputError);
  });

  it("requires subject proof policy to be none or omitted for generated-key provisioning", async () => {
    const issueWithGeneratedRecipientKey = vi.fn();
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey,
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });
    const sourcePayload = createDraftPayload();
    const proofDraftPayload = {
      ...sourcePayload,
      subjectProofPolicy: { mode: "session" as const, maxAgeSeconds: 300 },
      subjects: [{
        ...sourcePayload.subjects[0]!,
        keyBindings: [createProvisioningBinding("existing-key")],
      }],
    };
    const draft = MajikLicenseDraft.create(proofDraftPayload);

    await expect(issuer.issueWithGeneratedRecipientKey(draft, {
      subjectId: "subject-001",
      recipientKeyProvisioner: { generateRecipientKey: vi.fn() },
    })).rejects.toBeInstanceOf(MajikLicensePolicyError);
    expect(issueWithGeneratedRecipientKey).not.toHaveBeenCalled();
  });

  it("only provisions a single subject when recipient acceptance is disabled", async () => {
    const issueWithGeneratedRecipientKey = vi.fn();
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey,
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });
    const provisioner = { generateRecipientKey: vi.fn() };
    const allDraft = MajikLicenseDraft.create(createPendingDocument("all").payload);
    await expect(issuer.issueWithGeneratedRecipientKey(allDraft, {
      subjectId: "subject-001",
      recipientKeyProvisioner: provisioner,
    })).rejects.toBeInstanceOf(MajikLicenseAuthorizationError);
    expect(issueWithGeneratedRecipientKey).not.toHaveBeenCalled();

    const multiSubject = createPendingDocument().payload;
    multiSubject.subjects.push({ subjectId: "subject-002" });
    const multiDraft = MajikLicenseDraft.create(multiSubject);
    await expect(issuer.issueWithGeneratedRecipientKey(multiDraft, {
      subjectId: "subject-001",
      recipientKeyProvisioner: provisioner,
    })).rejects.toBeInstanceOf(MajikLicensePolicyError);
    expect(issueWithGeneratedRecipientKey).not.toHaveBeenCalled();
  });

  it("returns a finalized license and a separate one-time recovery handle", async () => {
    const material = createProvisioningMaterial();
    const license = createProvisionedFinalizedLicense(material.keyFingerprint);
    const provisioner = { generateRecipientKey: vi.fn() };
    const issueWithGeneratedRecipientKey = vi.fn(async () => ({
      license,
      publicKeyBinding: createProvisioningBinding(material.keyFingerprint),
      recipientProvisioning: material,
    }));
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey,
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });
    const draft = MajikLicenseDraft.create(createDraftPayload());
    const options = {
      subjectId: "subject-001",
      recipientKeyProvisioner: provisioner,
      signaturePolicy: { algorithms: ["classic:ed25519"] },
    };

    const result = await issuer.issueWithGeneratedRecipientKey(draft, options);
    expect(issueWithGeneratedRecipientKey).toHaveBeenCalledWith(draft, options);
    expect(result.license).toBe(license);
    expect(result.publicKeyBinding).toEqual(createProvisioningBinding(material.keyFingerprint));
    expect(result.recipientProvisioning).not.toBe(material);
    expect(result.recipientProvisioning.keyFingerprint).toBe(material.keyFingerprint);
    expect(result.recipientProvisioning).toMatchObject({
      recoveryProfileId: "majik-key-recovery-v1-test",
      mnemonicLanguage: "en",
      entropyBits: 128,
      wordCount: 12,
    });
    expect(Object.isFrozen(result)).toBe(true);
    expect(material.takeMnemonic).not.toHaveBeenCalled();
    expect(JSON.stringify(result.license.toJSON())).not.toContain("TEST-ONLY-NOT-A-REAL-RECOVERY-PHRASE");

    expect(JSON.stringify(result.recipientProvisioning)).not.toContain("TEST-ONLY-NOT-A-REAL-RECOVERY-PHRASE");
    expect(result.recipientProvisioning.takeMnemonic()).toBe("TEST-ONLY-NOT-A-REAL-RECOVERY-PHRASE");
    expect(material.takeMnemonic).toHaveBeenCalledOnce();
    expect(() => result.recipientProvisioning.takeMnemonic()).toThrow(MajikLicenseAuthorizationError);
    result.recipientProvisioning.dispose();
    result.recipientProvisioning.dispose();
    expect(material.dispose).toHaveBeenCalledOnce();
    expect(() => result.recipientProvisioning.takeMnemonic()).toThrow(MajikLicenseAuthorizationError);
  });

  it("disposes provisioning material if the issuer port returns an unfinalized license", async () => {
    const material = createProvisioningMaterial();
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey: vi.fn(async () => ({
        license: createPendingLicense("none", "required"),
        publicKeyBinding: createProvisioningBinding(material.keyFingerprint),
        recipientProvisioning: material,
      })),
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });

    await expect(issuer.issueWithGeneratedRecipientKey(
      MajikLicenseDraft.create(createDraftPayload()),
      {
        subjectId: "subject-001",
        recipientKeyProvisioner: { generateRecipientKey: vi.fn() },
      },
    )).rejects.toBeInstanceOf(MajikLicensePolicyError);
    expect(material.dispose).toHaveBeenCalledOnce();
    expect(material.takeMnemonic).not.toHaveBeenCalled();
  });

  it("rejects a final license that does not bind the provisioned public key", async () => {
    const material = createProvisioningMaterial();
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey: vi.fn(async () => ({
        license: createFinalizedLicense("required"),
        publicKeyBinding: createProvisioningBinding(material.keyFingerprint),
        recipientProvisioning: material,
      })),
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });

    await expect(issuer.issueWithGeneratedRecipientKey(
      MajikLicenseDraft.create(createDraftPayload()),
      {
        subjectId: "subject-001",
        recipientKeyProvisioner: { generateRecipientKey: vi.fn() },
      },
    )).rejects.toBeInstanceOf(MajikLicensePolicyError);
    expect(material.dispose).toHaveBeenCalledOnce();
  });

  it("rejects a recovery handle that exposes a generic toJSON method", async () => {
    const material = {
      ...createProvisioningMaterial(),
      toJSON: vi.fn(() => ({ mnemonic: "TEST-ONLY-SECRET" })),
    };
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey: vi.fn(async () => ({
        license: createProvisionedFinalizedLicense(material.keyFingerprint),
        publicKeyBinding: createProvisioningBinding(material.keyFingerprint),
        recipientProvisioning: material,
      })),
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });

    await expect(issuer.issueWithGeneratedRecipientKey(
      MajikLicenseDraft.create(createDraftPayload()),
      {
        subjectId: "subject-001",
        recipientKeyProvisioner: { generateRecipientKey: vi.fn() },
      },
    )).rejects.toBeInstanceOf(MajikLicenseConfigurationError);
    expect(material.dispose).toHaveBeenCalledOnce();
  });

  it("rejects generated-key issuance that mutates any other issuer-signed draft claim", async () => {
    const material = createProvisioningMaterial();
    const validLicense = createProvisionedFinalizedLicense(material.keyFingerprint);
    const document = validLicense.toJSON();
    const alteredLicense = new MajikLicenseFactory(createLicenseCodecs()).fromJSON({
      ...document,
      payload: {
        ...document.payload,
        entitlements: document.payload.entitlements.map((grant) => ({
          ...grant,
          quantity: 99,
        })),
      },
    });
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey: vi.fn(async () => ({
        license: alteredLicense,
        publicKeyBinding: createProvisioningBinding(material.keyFingerprint),
        recipientProvisioning: material,
      })),
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });

    await expect(issuer.issueWithGeneratedRecipientKey(
      MajikLicenseDraft.create(createDraftPayload()),
      {
        subjectId: "subject-001",
        recipientKeyProvisioner: { generateRecipientKey: vi.fn() },
      },
    )).rejects.toBeInstanceOf(MajikLicensePolicyError);
    expect(material.dispose).toHaveBeenCalledOnce();
  });

  it("disposes an empty mnemonic result and does not permit a retry", async () => {
    const material = {
      ...createProvisioningMaterial(),
      takeMnemonic: vi.fn(() => "   "),
    };
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey: vi.fn(async () => ({
        license: createProvisionedFinalizedLicense(material.keyFingerprint),
        publicKeyBinding: createProvisioningBinding(material.keyFingerprint),
        recipientProvisioning: material,
      })),
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });
    const result = await issuer.issueWithGeneratedRecipientKey(
      MajikLicenseDraft.create(createDraftPayload()),
      {
        subjectId: "subject-001",
        recipientKeyProvisioner: { generateRecipientKey: vi.fn() },
      },
    );

    expect(() => result.recipientProvisioning.takeMnemonic())
      .toThrow(MajikLicenseConfigurationError);
    expect(material.takeMnemonic).toHaveBeenCalledOnce();
    expect(material.dispose).toHaveBeenCalledOnce();
    expect(() => result.recipientProvisioning.takeMnemonic())
      .toThrow(MajikLicenseAuthorizationError);
  });

  it("disposes the handle when the provider fails while revealing the mnemonic", async () => {
    const material = {
      ...createProvisioningMaterial(),
      takeMnemonic: vi.fn(() => {
        throw new Error("test provider failure");
      }),
    };
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey: vi.fn(async () => ({
        license: createProvisionedFinalizedLicense(material.keyFingerprint),
        publicKeyBinding: createProvisioningBinding(material.keyFingerprint),
        recipientProvisioning: material,
      })),
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });
    const result = await issuer.issueWithGeneratedRecipientKey(
      MajikLicenseDraft.create(createDraftPayload()),
      {
        subjectId: "subject-001",
        recipientKeyProvisioner: { generateRecipientKey: vi.fn() },
      },
    );

    expect(() => result.recipientProvisioning.takeMnemonic()).toThrow("test provider failure");
    expect(material.takeMnemonic).toHaveBeenCalledOnce();
    expect(material.dispose).toHaveBeenCalledOnce();
    expect(() => result.recipientProvisioning.takeMnemonic())
      .toThrow(MajikLicenseAuthorizationError);
  });

  it("rejects an enumerable mnemonic property on the recovery handle", async () => {
    const material = {
      ...createProvisioningMaterial(),
      mnemonic: "TEST-ONLY-SECRET",
    };
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey: vi.fn(async () => ({
        license: createProvisionedFinalizedLicense(material.keyFingerprint),
        publicKeyBinding: createProvisioningBinding(material.keyFingerprint),
        recipientProvisioning: material,
      })),
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });

    await expect(issuer.issueWithGeneratedRecipientKey(
      MajikLicenseDraft.create(createDraftPayload()),
      {
        subjectId: "subject-001",
        recipientKeyProvisioner: { generateRecipientKey: vi.fn() },
      },
    )).rejects.toBeInstanceOf(MajikLicenseConfigurationError);
    expect(material.dispose).toHaveBeenCalledOnce();
  });

  it("rejects collection into finalized licenses or finalized recipient responses", async () => {
    const collectAcceptance = vi.fn();
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey: vi.fn(),
      collectAcceptance,
      finalize: vi.fn(),
    });
    const pending = createPendingLicense();
    const finalized = createFinalizedLicense();

    expect(() => issuer.collectAcceptance(finalized, pending)).toThrow(MajikLicenseAuthorizationError);
    expect(() => issuer.collectAcceptance(pending, finalized)).toThrow(MajikLicenseAuthorizationError);
    expect(collectAcceptance).not.toHaveBeenCalled();
  });

  it("rejects recipient responses for another license ID", () => {
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      issueWithGeneratedRecipientKey: vi.fn(),
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });
    const pending = createPendingLicense();
    const other = createPendingLicense();
    expect(() => issuer.collectAcceptance(pending, {
      ...other,
      payload: { ...other.payload, licenseId: "different-license" },
    } as never)).toThrow(MajikLicenseAuthorizationError);
  });
});

describe("MajikLicenseRecipient facade", () => {
  it("refuses acceptance when the signed policy is none", () => {
    const accept = vi.fn();
    const recipient = new MajikLicenseRecipient({ accept });
    expect(() => recipient.accept(createPendingLicense("none"), {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider,
    })).toThrow(MajikLicenseAuthorizationError);
    expect(accept).not.toHaveBeenCalled();
  });

  it("requires the subject to have an issuer-designated acceptance binding", () => {
    const accept = vi.fn();
    const recipient = new MajikLicenseRecipient({ accept });
    expect(() => recipient.accept(createPendingLicense("all"), {
      subjectId: "unknown-subject",
      audience: "com.publisher.desktop",
      keyProvider,
    })).toThrow(MajikLicenseAuthorizationError);
    expect(accept).not.toHaveBeenCalled();
  });

  it("delegates an eligible acceptance to the local key provider port", async () => {
    const accepted = createPendingLicense("all");
    const accept = vi.fn(async () => accepted);
    const recipient = new MajikLicenseRecipient({ accept });
    const result = await recipient.accept(createPendingLicense("all"), {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider,
    });
    expect(result).toBe(accepted);
    expect(accept).toHaveBeenCalledOnce();
  });

  it("refuses to append acceptance to a finalized license", () => {
    const accept = vi.fn();
    const recipient = new MajikLicenseRecipient({ accept });
    expect(() => recipient.accept(createFinalizedLicense(), {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider,
    })).toThrow(MajikLicenseAuthorizationError);
    expect(accept).not.toHaveBeenCalled();
  });
});
