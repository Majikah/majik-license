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
    ...(options.extensions !== undefined ? { extensions: options.extensions } : {}),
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
  extensions?: LicensePayloadV1["extensions"],
) {
  const payload = createPayload({
    licenseId,
    activation,
    ...(revocation ? { revocation } : {}),
    ...(extensions ? { extensions } : {}),
  });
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
