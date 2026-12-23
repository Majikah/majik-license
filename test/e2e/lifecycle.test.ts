import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MajikKey } from "@majikah/majik-key";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { MajikKeyProviderAdapter } from "../../src/adapters/majik-key/majik-key-provider-adapter.js";
import { MajikSignatureV2Adapter } from "../../src/adapters/majik-signature/majik-signature-v2-adapter.js";
import { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import { MajikLicenseIssuerV1Service } from "../../src/issuer/majik-license-issuer-v1-service.js";
import { MajikLicenseRecipient } from "../../src/recipient/majik-license-recipient.js";
import { MajikLicenseRecipientV1Service } from "../../src/recipient/majik-license-recipient-v1-service.js";
import { MajikLicenseVerifier as MajikLicenseVerifierFacade } from "../../src/verifier/majik-license-verifier.js";
import { MajikLicenseVerifierV1Service } from "../../src/verifier/majik-license-verifier-v1-service.js";
import { MajikLicenseRuntime } from "../../src/runtime/majik-license-runtime.js";
import type { TrustedIssuerKey } from "../../src/core/types/issuer.js";
import type { LicensePayloadV1 } from "../../src/core/types/payload.js";
import type { SubjectKeyBinding } from "../../src/core/types/key.js";
import {
  createSubjectEnrollmentTestStateProvider,
  issueWithSubjectEnrollment,
} from "../helpers/subject-enrollment.js";

const PASSPHRASE = "majik-license-end-to-end-test";
const ISSUER_ID = "publisher.example";
const ISSUER_KEY_ID = "publisher-signing-key-e2e";
const SUBJECT_ID = "subject-e2e-001";
const AUDIENCE = "com.publisher.desktop";
const TEST_TIMEOUT_MS = 180_000;

let issuerKey: MajikKey;
let recipientKey: MajikKey;
let unrelatedKey: MajikKey;
let factory: MajikLicenseFactory;
let cbor: CborXDeterministicCodec;
let issuer: MajikLicenseIssuer;
let recipientBinding: SubjectKeyBinding;
let trustedIssuer: TrustedIssuerKey;

async function createKey(label: string): Promise<MajikKey> {
  const mnemonic = await MajikKey.generateMnemonic(128, "en");
  return MajikKey.create(mnemonic, PASSPHRASE, label);
}

function createKeyProvider(key: MajikKey): MajikKeyProviderAdapter {
  return new MajikKeyProviderAdapter({
    resolveKey: (subjectId) => subjectId === SUBJECT_ID ? key : undefined,
  });
}

function createIssuerTrustProvider(available = true) {
  return {
    resolve: async (issuerId: string, keyId: string) => {
      if (!available || issuerId !== ISSUER_ID || keyId !== ISSUER_KEY_ID) {
        return undefined;
      }
      return trustedIssuer;
    },
  };
}

function createRecipient(signingKey: MajikKey): MajikLicenseRecipient {
  return new MajikLicenseRecipient(new MajikLicenseRecipientV1Service({
    factory,
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({ signingKey, cbor }),
    issuerTrustProvider: createIssuerTrustProvider(),
  }));
}

function createVerifier(trustAvailable = true): MajikLicenseVerifierFacade {
  const service = new MajikLicenseVerifierV1Service({
    factory,
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
    issuerTrustProvider: createIssuerTrustProvider(trustAvailable),
  });
  return new MajikLicenseVerifierFacade(service);
}

function makePayload(options: {
  readonly licenseId: string;
  readonly acceptanceMode: "none" | "all";
  readonly expiresAt?: string;
}): LicensePayloadV1 {
  const issuedAt = new Date(Date.now() - 10_000).toISOString();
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
      subjectId: SUBJECT_ID,
      ...(options.acceptanceMode === "all"
        ? {
            acceptanceKeyBindingFingerprint: recipientBinding.fingerprint,
            keyBindings: [recipientBinding],
          }
        : {}),
    }],
    entitlements: [{
      name: "feature.premium",
      scope: { kind: "license" },
      quantity: 5,
      unit: "seats",
    }],
    validity: {
      issuedAt,
      expiresAt: options.expiresAt ?? new Date(Date.now() + 60 * 60 * 1_000).toISOString(),
    },
    acceptancePolicy: options.acceptanceMode === "none"
      ? { mode: "none" }
      : { mode: "all" },
    activationPolicy: { mode: "none" },
  };
}

async function issueEnrolledDraft(draft: ReturnType<typeof MajikLicenseFactory.createDraft>) {
  return issueWithSubjectEnrollment(issuer, draft, cbor, {
    resolveSubjectKey: (subjectId, fingerprint) =>
      subjectId === SUBJECT_ID && fingerprint === recipientBinding.fingerprint
        ? recipientKey
        : undefined,
  });
}

async function createPendingAcceptanceLicense(licenseId: string) {
  const draft = MajikLicenseFactory.createDraft(makePayload({
    licenseId,
    acceptanceMode: "all",
  }));
  return issueEnrolledDraft(draft);
}

async function createFinalizedIssuerOnlyLicense(licenseId: string, expiresAt?: string) {
  const draft = MajikLicenseFactory.createDraft(makePayload({
    licenseId,
    acceptanceMode: "none",
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  }));
  return issuer.issue(draft);
}

describe("MajikLicense V1 end-to-end lifecycle", () => {
  beforeAll(async () => {
    issuerKey = await createKey("MJKLIC E2E issuer");
    recipientKey = await createKey("MJKLIC E2E recipient");
    unrelatedKey = await createKey("MJKLIC E2E unrelated recipient");

    cbor = new CborXDeterministicCodec();
    factory = new MajikLicenseFactory({
      cbor,
      json: new StrictJsonCodecV1(),
    });

    const issuerKeyProvider = createKeyProvider(issuerKey);
    const issuerBindings = await issuerKeyProvider.getSubjectKeyBindings(SUBJECT_ID);
    if (issuerBindings.length !== 1) throw new Error("Expected one issuer key binding");
    trustedIssuer = {
      issuerId: ISSUER_ID,
      keyId: ISSUER_KEY_ID,
      signerId: issuerKey.fingerprint,
      keys: issuerBindings[0]!.keys,
      status: "active",
    };

    const recipientKeyProvider = createKeyProvider(recipientKey);
    const recipientBindings = await recipientKeyProvider.getSubjectKeyBindings(SUBJECT_ID);
    if (recipientBindings.length !== 1) throw new Error("Expected one recipient key binding");
    recipientBinding = recipientBindings[0]!;

    const issuerService = new MajikLicenseIssuerV1Service({
      issuerId: ISSUER_ID,
      issuerKeyId: ISSUER_KEY_ID,
      signingKey: issuerKey,
      factory,
      cbor,
      signatureAdapter: new MajikSignatureV2Adapter({
        signingKey: issuerKey,
        cbor,
      }),
      subjectEnrollmentStateProvider: createSubjectEnrollmentTestStateProvider(),
    });
    issuer = new MajikLicenseIssuer(issuerService);
  }, TEST_TIMEOUT_MS);

  afterAll(() => {
    issuerKey?.lock();
    recipientKey?.lock();
    unrelatedKey?.lock();
  });

  it("runs draft → issue → recipient acceptance → collection → finalization → CBOR/JSON round-trips → verification → runtime", async () => {
    const draftPayload = makePayload({
      licenseId: "license-e2e-complete-lifecycle",
      acceptanceMode: "all",
    });
    const draft = MajikLicenseFactory.createDraft(draftPayload);
    expect(draft.payload).toMatchObject({
      licenseId: "license-e2e-complete-lifecycle",
      acceptancePolicy: { mode: "all" },
    });

    const pending = await issueEnrolledDraft(draft);
    expect(pending.isPending).toBe(true);
    expect(pending.isFinalized).toBe(false);

    // Persist and reload the actual .mjklic bytes before the recipient sees them.
    const receivedPending = factory.parseCBOR(pending.toBytes());
    expect(receivedPending.toJSON()).toEqual(pending.toJSON());
    expect(receivedPending.isPending).toBe(true);

    const acceptedResponse = await createRecipient(recipientKey).accept(receivedPending, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      keyProvider: createKeyProvider(recipientKey),
    });
    expect(acceptedResponse.isPending).toBe(true);
    expect(acceptedResponse.payload).toEqual(pending.payload);

    // The issuer receives a separately serialized response, not an in-memory object.
    const returnedResponse = factory.parseCBOR(acceptedResponse.toBytes());
    expect(returnedResponse.toJSON()).toEqual(acceptedResponse.toJSON());

    const collected = await issuer.collectAcceptance(pending, returnedResponse);
    expect(collected.isPending).toBe(true);

    const finalized = await issuer.finalize(collected);
    expect(finalized.isFinalized).toBe(true);
    expect(finalized.document.proofs.finalizationAttestation).toBeDefined();

    const cborRoundTrip = factory.parseCBOR(finalized.toBytes());
    const jsonRoundTrip = factory.parseJSON(finalized.stringifyJSON());
    expect(cborRoundTrip.toJSON()).toEqual(finalized.toJSON());
    expect(jsonRoundTrip.toJSON()).toEqual(finalized.toJSON());

    const verifier = createVerifier();
    const verificationOptions = {
      audience: AUDIENCE,
      subjectId: SUBJECT_ID,
      now: new Date().toISOString(),
    };
    const result = await verifier.verifyDetailed(cborRoundTrip, verificationOptions);
    expect(result).toMatchObject({
      valid: true,
      finalized: true,
      activationStatus: "not-required",
      usable: true,
    });
    expect(result.issues).toEqual([]);

    const runtime = MajikLicenseRuntime.create({
      license: jsonRoundTrip,
      verifier,
      verification: verificationOptions,
    });
    expect(await runtime.hasEntitlement({
      name: "feature.premium",
      subjectId: SUBJECT_ID,
      minimumQuantity: 5,
    })).toBe(true);

    const protectedCall = runtime.protect(
      async (value: string) => "licensed:" + value,
      { name: "feature.premium", subjectId: SUBJECT_ID, minimumQuantity: 5 },
    );
    await expect(protectedCall("request-001")).resolves.toBe("licensed:request-001");
  }, TEST_TIMEOUT_MS);

  it("enforces only the feature entitlements explicitly granted by the publisher", async () => {
    const basePayload = makePayload({
      licenseId: "license-e2e-feature-scoped-entitlements",
      acceptanceMode: "none",
    });
    const featureScopedPayload: LicensePayloadV1 = {
      ...basePayload,
      entitlements: [
        {
          name: "feature.export",
          scope: { kind: "license" },
          value: true,
        },
        {
          name: "feature.reporting",
          scope: { kind: "license" },
          quantity: 2,
          unit: "seats",
        },
      ],
    };
    const license = await issuer.issue(MajikLicenseFactory.createDraft(featureScopedPayload));
    const verifier = createVerifier();
    const verificationOptions = {
      audience: AUDIENCE,
      subjectId: SUBJECT_ID,
      now: new Date(Date.now() + 60_000).toISOString(),
    };
    const runtime = MajikLicenseRuntime.create({
      license,
      verifier,
      verification: verificationOptions,
    });

    expect(await runtime.hasEntitlement({
      name: "feature.export",
      subjectId: SUBJECT_ID,
    })).toBe(true);
    expect(await runtime.hasEntitlement({
      name: "feature.reporting",
      subjectId: SUBJECT_ID,
      minimumQuantity: 2,
    })).toBe(true);
    expect(await runtime.hasEntitlement({
      name: "feature.reporting",
      subjectId: SUBJECT_ID,
      minimumQuantity: 3,
    })).toBe(false);
    expect(await runtime.hasEntitlement({
      name: "feature.admin",
      subjectId: SUBJECT_ID,
    })).toBe(false);
    expect(await runtime.hasEntitlement({
      name: "feature.premium",
      subjectId: SUBJECT_ID,
    })).toBe(false);

    let ungrantedFeatureExecuted = false;
    const protectedAdminFeature = runtime.protect(
      () => {
        ungrantedFeatureExecuted = true;
        return "must-not-run";
      },
      { name: "feature.admin", subjectId: SUBJECT_ID },
    );
    await expect(protectedAdminFeature()).rejects.toThrow(
      "Required license entitlement is not granted",
    );
    expect(ungrantedFeatureExecuted).toBe(false);
  }, TEST_TIMEOUT_MS);

  it("enforces publisher-signed application-version and device-count constraints", async () => {
    const basePayload = makePayload({
      licenseId: "license-e2e-publisher-strict-constraints",
      acceptanceMode: "none",
    });
    const strictPayload: LicensePayloadV1 = {
      ...basePayload,
      constraints: [
        { type: "minimum-version", version: "2.5.0" },
        { type: "max-devices", maximum: 1 },
      ],
    };
    const license = await issuer.issue(MajikLicenseFactory.createDraft(strictPayload));
    const verifier = createVerifier();
    const verificationNow = new Date(Date.now() + 60_000).toISOString();

    const unsupportedVersion = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: SUBJECT_ID,
      applicationVersion: "2.4.9",
      deviceCount: 1,
      now: verificationNow,
    });
    expect(unsupportedVersion.valid).toBe(false);
    expect(unsupportedVersion.usable).toBe(false);
    expect(unsupportedVersion.issues.map((issue) => issue.code)).toContain("MINIMUM_VERSION_NOT_MET");

    const excessDevices = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: SUBJECT_ID,
      applicationVersion: "2.5.0",
      deviceCount: 2,
      now: verificationNow,
    });
    expect(excessDevices.valid).toBe(false);
    expect(excessDevices.usable).toBe(false);
    expect(excessDevices.issues.map((issue) => issue.code)).toContain("MAX_DEVICES_EXCEEDED");

    const missingHostContext = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: SUBJECT_ID,
      now: verificationNow,
    });
    expect(missingHostContext.valid).toBe(false);
    expect(missingHostContext.usable).toBe(false);
    expect(missingHostContext.issues.map((issue) => issue.code)).toContain("APPLICATION_VERSION_REQUIRED");
    expect(missingHostContext.issues.map((issue) => issue.code)).toContain("DEVICE_COUNT_REQUIRED");
  }, TEST_TIMEOUT_MS);

  it("automatically finalizes an issuer-only license and keeps its JSON/CBOR identity", async () => {
    const finalized = await createFinalizedIssuerOnlyLicense("license-e2e-issuer-only");
    expect(finalized.isFinalized).toBe(true);
    expect(finalized.payload.acceptancePolicy.mode).toBe("none");

    const fromCbor = factory.parseCBOR(finalized.toBytes());
    const fromJson = factory.parseJSON(finalized.stringifyJSON());
    expect(fromCbor.toJSON()).toEqual(finalized.toJSON());
    expect(fromJson.toJSON()).toEqual(finalized.toJSON());

    const result = await createVerifier().verifyDetailed(fromCbor, {
      audience: AUDIENCE,
      subjectId: SUBJECT_ID,
      now: new Date().toISOString(),
    });
    expect(result).toMatchObject({
      valid: true,
      finalized: true,
      usable: true,
    });
  }, TEST_TIMEOUT_MS);

  it("keeps pending licenses unusable and never executes a protected callback", async () => {
    const pending = await createPendingAcceptanceLicense("license-e2e-pending-gate");
    const verifier = createVerifier();
    const runtime = MajikLicenseRuntime.create({
      license: pending,
      verifier,
      verification: { audience: AUDIENCE, subjectId: SUBJECT_ID },
    });
    let callbackExecuted = false;

    expect(await runtime.hasEntitlement({ name: "feature.premium", subjectId: SUBJECT_ID })).toBe(false);
    const protectedCall = runtime.protect(
      () => {
        callbackExecuted = true;
        return "should-not-run";
      },
      { name: "feature.premium", subjectId: SUBJECT_ID },
    );
    await expect(protectedCall()).rejects.toThrow();
    expect(callbackExecuted).toBe(false);
  }, TEST_TIMEOUT_MS);

  it("rejects an untrusted issuer, mismatched audience/subject, and payload tampering", async () => {
    const license = await createFinalizedIssuerOnlyLicense("license-e2e-negative-verification");
    const verifier = createVerifier();

    const untrusted = await createVerifier(false).verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: SUBJECT_ID,
    });
    expect(untrusted.valid).toBe(false);
    expect(untrusted.issues.some((issue) => issue.check === "issuer-trust")).toBe(true);

    const wrongAudience = await verifier.verifyDetailed(license, {
      audience: "com.other.application",
      subjectId: SUBJECT_ID,
    });
    expect(wrongAudience.valid).toBe(false);
    expect(wrongAudience.issues.some((issue) => issue.code === "AUDIENCE_MISMATCH")).toBe(true);

    const wrongSubject = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: "subject-not-in-license",
    });
    expect(wrongSubject.valid).toBe(false);
    expect(wrongSubject.issues.some((issue) => issue.code === "SUBJECT_NOT_LICENSED")).toBe(true);

    const tampered = factory.fromJSON({
      ...license.document,
      payload: {
        ...license.payload,
        entitlements: [],
      },
    });
    const tamperedResult = await verifier.verifyDetailed(tampered, {
      audience: AUDIENCE,
      subjectId: SUBJECT_ID,
    });
    expect(tamperedResult.valid).toBe(false);
    expect(tamperedResult.checks["issuer-signature"]).toBe(false);
  }, TEST_TIMEOUT_MS);

  it("enforces the expiration boundary at not-expired and exactly-expired times", async () => {
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1_000).toISOString();
    const license = await createFinalizedIssuerOnlyLicense(
      "license-e2e-expiration-boundary",
      expiresAt,
    );
    const verifier = createVerifier();

    const justBeforeExpiry = new Date(Date.parse(expiresAt) - 1).toISOString();
    const valid = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: SUBJECT_ID,
      now: justBeforeExpiry,
    });
    expect(valid.valid).toBe(true);
    expect(valid.usable).toBe(true);

    const expired = await verifier.verifyDetailed(license, {
      audience: AUDIENCE,
      subjectId: SUBJECT_ID,
      now: expiresAt,
    });
    expect(expired.valid).toBe(false);
    expect(expired.usable).toBe(false);
    expect(expired.issues.some((issue) => issue.code === "LICENSE_EXPIRED")).toBe(true);
  }, TEST_TIMEOUT_MS);

  it("rejects wrong-recipient acceptance and prevents changed or replayed responses from being collected", async () => {
    const pending = await createPendingAcceptanceLicense("license-e2e-acceptance-negative");
    const recipient = createRecipient(recipientKey);

    await expect(async () => recipient.accept(pending, {
      subjectId: SUBJECT_ID,
      audience: "com.other.application",
      keyProvider: createKeyProvider(recipientKey),
    })).rejects.toThrow(/not issued for the requested application audience/i);

    await expect(createRecipient(unrelatedKey).accept(pending, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      keyProvider: createKeyProvider(unrelatedKey),
    })).rejects.toThrow();

    const accepted = await recipient.accept(pending, {
      subjectId: SUBJECT_ID,
      audience: AUDIENCE,
      keyProvider: createKeyProvider(recipientKey),
    });
    const changedResponse = factory.fromJSON({
      ...accepted.document,
      payload: {
        ...accepted.payload,
        entitlements: [],
      },
    });
    await expect(issuer.collectAcceptance(pending, changedResponse)).rejects.toThrow();

    const collected = await issuer.collectAcceptance(pending, accepted);
    await expect(issuer.collectAcceptance(collected, accepted)).rejects.toThrow();
  }, TEST_TIMEOUT_MS);
});
