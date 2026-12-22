import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MajikKey, type KeyId } from "@majikah/majik-key";
import { DEFAULT_SIGNATURE_ALGORITHMS } from "@majikah/majik-signature";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import { MajikLicenseIssuerV1Service } from "../../src/issuer/majik-license-issuer-v1-service.js";
import { MajikLicenseRecipient } from "../../src/recipient/majik-license-recipient.js";
import { MajikLicenseRecipientV1Service } from "../../src/recipient/majik-license-recipient-v1-service.js";
import { MajikKeyProviderAdapter } from "../../src/adapters/majik-key/majik-key-provider-adapter.js";
import { MajikSignatureV2Adapter } from "../../src/adapters/majik-signature/majik-signature-v2-adapter.js";
import { MajikLicenseVerifierV1Service } from "../../src/verifier/majik-license-verifier-v1-service.js";
import type { LicensePayloadV1 } from "../../src/core/types/payload.js";
import type { SignerDescriptor } from "../../src/core/types/key.js";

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

function trustProvider() {
  const descriptor = signerDescriptor(issuerKey);
  const trusted = Object.freeze({
    issuerId: ISSUER_ID,
    keyId: ISSUER_KEY_ID,
    signerId: issuerKey.fingerprint,
    keys: descriptor.keys,
    status: "active" as const,
  });
  return {
    trusted,
    provider: {
      resolve: async (issuerId: string, keyId: string) =>
        issuerId === ISSUER_ID && keyId === ISSUER_KEY_ID ? trusted : undefined,
    },
  };
}

function createVerifier(
  issuerTrustProvider = trustProvider().provider,
  extra: {
    activationReceiptVerifier?: ConstructorParameters<typeof MajikLicenseVerifierV1Service>[0]["activationReceiptVerifier"];
    revocationProvider?: ConstructorParameters<typeof MajikLicenseVerifierV1Service>[0]["revocationProvider"];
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
    }],
    entitlements: [{
      name: "feature.premium",
      scope: { kind: "license" },
      quantity: 5,
    }],
    validity: { issuedAt, expiresAt },
    acceptancePolicy: acceptance === "none" ? { mode: "none" } : { mode: "all" },
    activationPolicy: { mode: options.activation ?? "none" },
    ...(options.revocation !== undefined ? { revocation: options.revocation } : {}),
  };
}

function createIssuer(): MajikLicenseIssuer {
  const service = new MajikLicenseIssuerV1Service({
    issuerId: ISSUER_ID,
    issuerKeyId: ISSUER_KEY_ID,
    signingKey: issuerKey,
    factory,
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor }),
  });
  return new MajikLicenseIssuer(service);
}

async function issue(
  licenseId: string,
  activation: "none" | "required" = "none",
  revocation?: { readonly revocationId: string; readonly statusUrl?: string },
) {
  const payload = createPayload({ licenseId, activation, ...(revocation ? { revocation } : {}) });
  return createIssuer().issue(MajikLicenseFactory.createDraft(payload));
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
    const pending = await issuer.issue(MajikLicenseFactory.createDraft(payload));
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
