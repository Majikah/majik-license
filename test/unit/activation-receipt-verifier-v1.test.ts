import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MajikKey, type KeyId } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  MajikSignatureRecordV2,
} from "@majikah/majik-signature";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { MajikKeyProviderAdapter } from "../../src/adapters/majik-key/majik-key-provider-adapter.js";
import { MajikSignatureV2Adapter } from "../../src/adapters/majik-signature/majik-signature-v2-adapter.js";
import {
  MajikLicenseActivationReceiptVerifierV1,
  parseActivationReceiptV1,
} from "../../src/activation/activation-receipt-verifier-v1.js";
import { activationReceiptStatementToCborWire, encodeActivationReceiptStatementV1 } from "../../src/protocol/v1/activation-receipt.js";
import { MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN } from "../../src/protocol/v1/canonical.js";
import type { ActivationReceiptV1, ActivationReceiptStatementV1 } from "../../src/core/types/activation.js";
import type {
  ActivationReceiptVerificationContext,
  ActivationStateConsumptionRequest,
  ActivationStateConsumptionResult,
  ActivationStateProvider,
  TrustedActivationAuthority,
} from "../../src/activation/types.js";
import type { SubjectKeyBinding } from "../../src/core/types/key.js";
import type { JsonObject } from "../../src/core/types/common.js";

const PASSPHRASE = "majik-license-activation-verifier-test";
const ALGORITHMS = [...DEFAULT_SIGNATURE_ALGORITHMS];
const ISSUER_ID = "publisher.example";
const AUTHORITY_ID = "publisher-activation-service";
const AUTHORITY_KEY_ID = "activation-key-01";

let authorityKey: MajikKey;
let recipientKey: MajikKey;
let cbor: CborXDeterministicCodec;
let recipientBinding: SubjectKeyBinding;

async function createKey(label: string): Promise<MajikKey> {
  const mnemonic = await MajikKey.generateMnemonic(128, "en");
  return MajikKey.create(mnemonic, PASSPHRASE, label);
}

function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function authorityTrust(overrides: {
  readonly status?: TrustedActivationAuthority["status"];
  readonly retiredAt?: string;
  readonly allowedIssuerIds?: readonly string[];
} = {}) {
  const descriptor: TrustedActivationAuthority = {
    authorityId: AUTHORITY_ID,
    keyId: AUTHORITY_KEY_ID,
    signerId: authorityKey.fingerprint,
    keys: ALGORITHMS.map((algorithmId) => ({
      keyId: algorithmId,
      algorithmId,
      encoding: "base64url" as const,
      publicKey: base64Url(authorityKey.getPublicKey(algorithmId as KeyId)),
    })),
    ...overrides,
    status: overrides.status ?? "active",
  };
  return {
    trusted: descriptor,
    provider: {
      resolve: async (authorityId: string, keyId: string) =>
        authorityId === AUTHORITY_ID && keyId === AUTHORITY_KEY_ID
          ? descriptor
          : undefined,
    },
  };
}

function currentContext(): ActivationReceiptVerificationContext {
  const now = new Date();
  const minus = (milliseconds: number) => new Date(now.getTime() - milliseconds).toISOString();
  const plus = (milliseconds: number) => new Date(now.getTime() + milliseconds).toISOString();
  return {
    licenseId: "license-activation-001",
    finalizedLicenseDigest: { algorithm: "sha3-512", value: "a".repeat(128) },
    issuerId: ISSUER_ID,
    licenseIssuedAt: minus(60 * 60 * 1000),
    licenseNotBefore: minus(30 * 60 * 1000),
    licenseExpiresAt: plus(24 * 60 * 60 * 1000),
    subjectId: "subject-001",
    recipientKeyFingerprint: recipientBinding.fingerprint,
    expectedSubjectKeyBinding: recipientBinding,
    now: now.toISOString(),
  };
}

async function createReceipt(
  overrides: Partial<ActivationReceiptStatementV1> = {},
): Promise<ActivationReceiptV1> {
  const context = currentContext();
  const activatedAt = new Date(Date.parse(context.now) - 2_000).toISOString();
  const expiresAt = new Date(Date.parse(context.now) + 60 * 60 * 1000).toISOString();
  const statement: ActivationReceiptStatementV1 = Object.freeze({
    protocolVersion: 1,
    payloadSchemaVersion: 1,
    containerVersion: 1,
    purpose: "activate-license",
    licenseId: context.licenseId,
    finalizedLicenseDigest: context.finalizedLicenseDigest,
    issuerId: context.issuerId,
    activationAuthority: {
      authorityId: AUTHORITY_ID,
      keyId: AUTHORITY_KEY_ID,
    },
    subjectId: context.subjectId,
    recipientKeyBinding: recipientBinding,
    recipientKeyFingerprint: recipientBinding.fingerprint,
    requiredAlgorithms: ALGORITHMS,
    activationId: "activation-001",
    challengeId: "challenge-001",
    activatedAt,
    expiresAt,
    ...overrides,
  });
  const payload = encodeActivationReceiptStatementV1(cbor, statement);
  const domain = new TextEncoder().encode(MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN);
  const signedContent = new Uint8Array(domain.byteLength + payload.byteLength);
  signedContent.set(domain, 0);
  signedContent.set(payload, domain.byteLength);
  const record = await MajikSignatureRecordV2.sign(signedContent, authorityKey, {
    algorithms: [...statement.requiredAlgorithms] as KeyId[],
    timestamp: statement.activatedAt,
    validUntil: statement.expiresAt,
  });
  signedContent.fill(0);
  return Object.freeze({
    format: "MJKLIC-ACTIVATION-RECEIPT",
    version: 1,
    statement,
    authoritySignature: record.toJSON() as unknown as JsonObject,
  });
}

function testStateProvider(
  result: ActivationStateConsumptionResult = { status: "consumed" },
  calls?: ActivationStateConsumptionRequest[],
): ActivationStateProvider {
  return {
    issueChallenge: async () => {
      throw new Error("Challenge issuance is not exercised by this verifier test double");
    },
    consumeChallenge: async (request) => {
      calls?.push(request);
      return result;
    },
  };
}

function createVerifier(
  resolve: (authorityId: string, keyId: string) => Promise<TrustedActivationAuthority | undefined>,
  activationStateProvider: ActivationStateProvider = testStateProvider(),
): MajikLicenseActivationReceiptVerifierV1 {
  return new MajikLicenseActivationReceiptVerifierV1({
    cbor,
    signatureAdapter: new MajikSignatureV2Adapter({ cbor }),
    authorityTrustProvider: { resolve },
    activationStateProvider,
  });
}

describe("MajikLicenseActivationReceiptVerifierV1", () => {
  beforeAll(async () => {
    authorityKey = await createKey("MJKLIC activation authority");
    recipientKey = await createKey("MJKLIC activation subject");
    cbor = new CborXDeterministicCodec();
    const provider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await provider.getSubjectKeyBindings("subject-001");
    if (!binding) throw new Error("Expected recipient public-key binding");
    recipientBinding = binding;
  }, 180_000);

  afterAll(() => {
    authorityKey?.lock();
    recipientKey?.lock();
  });

  it("parses, detaches, and freezes untrusted activation receipt JSON", async () => {
    const receipt = await createReceipt();
    const source = {
      ...receipt,
      authoritySignature: JSON.parse(JSON.stringify(receipt.authoritySignature)),
    };
    const parsed = parseActivationReceiptV1(source);

    expect(parsed).not.toBe(source);
    expect(parsed.authoritySignature).not.toBe(source.authoritySignature);
    expect(Object.isFrozen(parsed)).toBe(true);
    expect(Object.isFrozen(parsed.statement)).toBe(true);
    expect(Object.isFrozen(parsed.authoritySignature)).toBe(true);
    expect(parsed.statement).toEqual(receipt.statement);

    expect(() => parseActivationReceiptV1({
      ...source,
      unexpected: true,
    })).toThrow(/unsupported field/i);
  });

  it("maps only schema-defined recipient public-key fields to CBOR byte strings", async () => {
    const receipt = await createReceipt();
    const wire = activationReceiptStatementToCborWire(receipt.statement) as unknown as {
      recipientKeyBinding: { keys: readonly { publicKey: unknown }[] };
      finalizedLicenseDigest: { algorithm: unknown; value: unknown };
    };
    expect(wire.recipientKeyBinding.keys[0]?.publicKey).toBeInstanceOf(Uint8Array);
    expect(Object.isFrozen(wire)).toBe(true);
    expect(Object.isFrozen(wire.recipientKeyBinding)).toBe(true);
    expect(Object.isFrozen(wire.recipientKeyBinding.keys)).toBe(true);
    expect(Object.isFrozen(wire.recipientKeyBinding.keys[0])).toBe(true);
    expect(wire.finalizedLicenseDigest.algorithm).toBe(receipt.statement.finalizedLicenseDigest.algorithm);
    expect(wire.finalizedLicenseDigest.value).toBe(receipt.statement.finalizedLicenseDigest.value);
  });

  it("verifies a receipt using independently trusted authority keys and canonical statement bytes", async () => {
    const receipt = await createReceipt();
    const { provider } = authorityTrust();
    const result = await createVerifier(provider.resolve).verify(receipt, currentContext());
    expect(result).toEqual({ valid: true });
  });

  it("consumes the matching challenge only after the authority signature verifies", async () => {
    const receipt = await createReceipt();
    const { provider } = authorityTrust();
    const calls: ActivationStateConsumptionRequest[] = [];
    const result = await createVerifier(provider.resolve, testStateProvider({ status: "consumed" }, calls))
      .verify(receipt, currentContext());

    expect(result).toEqual({ valid: true });
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({
      activationAuthority: { authorityId: AUTHORITY_ID, keyId: AUTHORITY_KEY_ID },
      challengeId: receipt.statement.challengeId,
      activationId: receipt.statement.activationId,
      licenseId: receipt.statement.licenseId,
      finalizedLicenseDigest: receipt.statement.finalizedLicenseDigest,
      issuerId: receipt.statement.issuerId,
      subjectId: receipt.statement.subjectId,
      recipientKeyFingerprint: receipt.statement.recipientKeyFingerprint,
      requiredAlgorithms: receipt.statement.requiredAlgorithms,
      activatedAt: receipt.statement.activatedAt,
      expiresAt: receipt.statement.expiresAt,
    });
  });

  it("treats verification of the exact same active receipt as idempotent", async () => {
    const receipt = await createReceipt();
    const { provider } = authorityTrust();
    const result = await createVerifier(provider.resolve, testStateProvider({ status: "already-active" }))
      .verify(receipt, currentContext());
    expect(result).toEqual({ valid: true });
  });

  const stateFailures: readonly [ActivationStateConsumptionResult, string][] = [
    [{ status: "challenge-not-found" }, "ACTIVATION_CHALLENGE_NOT_FOUND"],
    [{ status: "challenge-expired" }, "ACTIVATION_CHALLENGE_EXPIRED"],
    [{ status: "challenge-binding-mismatch" }, "ACTIVATION_CHALLENGE_BINDING_MISMATCH"],
    [{ status: "replay-detected" }, "ACTIVATION_REPLAY_DETECTED"],
    [{ status: "activation-id-conflict" }, "ACTIVATION_ID_CONFLICT"],
    [{ status: "seat-limit-exceeded" }, "ACTIVATION_SEAT_LIMIT_EXCEEDED"],
    [{ status: "seat-reservation-invalid" }, "ACTIVATION_SEAT_RESERVATION_INVALID"],
  ];

  for (const [stateResult, reasonCode] of stateFailures) {
    it(`rejects activation when durable state reports ${stateResult.status}`, async () => {
      const receipt = await createReceipt();
      const { provider } = authorityTrust();
      const result = await createVerifier(provider.resolve, testStateProvider(stateResult))
        .verify(receipt, currentContext());
      expect(result).toMatchObject({ valid: false, reasonCode });
    });
  }

  it("rejects malformed results from the activation state provider", async () => {
    const receipt = await createReceipt();
    const { provider } = authorityTrust();
    const stateProvider = testStateProvider();
    stateProvider.consumeChallenge = async () =>
      undefined as unknown as ActivationStateConsumptionResult;

    const result = await createVerifier(provider.resolve, stateProvider).verify(receipt, currentContext());
    expect(result).toMatchObject({
      valid: false,
      reasonCode: "ACTIVATION_STATE_RESULT_INVALID",
    });
  });

  it("fails closed when durable activation state is unavailable", async () => {
    const receipt = await createReceipt();
    const { provider } = authorityTrust();
    const stateProvider = testStateProvider();
    stateProvider.consumeChallenge = async () => {
      throw new Error("database unavailable");
    };
    const result = await createVerifier(provider.resolve, stateProvider).verify(receipt, currentContext());
    expect(result).toMatchObject({ valid: false, reasonCode: "ACTIVATION_STATE_UNAVAILABLE" });
  });

  it("rejects an authority that is not in the independent trust provider", async () => {
    const receipt = await createReceipt();
    const result = await createVerifier(async () => undefined).verify(receipt, currentContext());
    expect(result).toMatchObject({ valid: false, reasonCode: "ACTIVATION_AUTHORITY_NOT_TRUSTED" });
  });

  it("rejects a statement modified after the authority signed it", async () => {
    const receipt = await createReceipt();
    const tampered = {
      ...receipt,
      statement: {
        ...receipt.statement,
        activationScope: "different-scope",
      },
    } as ActivationReceiptV1;
    const { provider } = authorityTrust();
    const stateCalls: ActivationStateConsumptionRequest[] = [];
    const result = await createVerifier(provider.resolve, testStateProvider({ status: "consumed" }, stateCalls))
      .verify(tampered, currentContext());
    expect(result).toMatchObject({ valid: false, reasonCode: "ACTIVATION_RECEIPT_SIGNATURE_INVALID" });
    expect(stateCalls).toHaveLength(0);
  });

  it("binds the receipt to the exact license digest, issuer, subject, and pre-enrolled recipient key", async () => {
    const receipt = await createReceipt();
    const { provider } = authorityTrust();
    const context = currentContext();
    const wrongDigest = {
      ...context,
      finalizedLicenseDigest: { algorithm: "sha3-512", value: "b".repeat(128) },
    };
    await expect(createVerifier(provider.resolve).verify(receipt, wrongDigest))
      .resolves.toMatchObject({ valid: false, reasonCode: "ACTIVATION_RECEIPT_CONTEXT_MISMATCH" });

    const otherKeyProvider = new MajikKeyProviderAdapter({ resolveKey: () => authorityKey });
    const [otherBinding] = await otherKeyProvider.getSubjectKeyBindings("subject-001");
    await expect(createVerifier(provider.resolve).verify(receipt, {
      ...context,
      recipientKeyEnrollment: "pre-enrolled",
      recipientKeyFingerprint: otherBinding!.fingerprint,
      expectedSubjectKeyBinding: otherBinding!,
    })).resolves.toMatchObject({ valid: false, reasonCode: "ACTIVATION_RECEIPT_CONTEXT_MISMATCH" });

    const mismatchedContexts = [
      { name: "license ID", value: { ...context, licenseId: "license-other" } },
      { name: "issuer ID", value: { ...context, issuerId: "another-publisher.example" } },
      { name: "subject ID", value: { ...context, subjectId: "subject-002" } },
    ] as const;
    for (const mismatch of mismatchedContexts) {
      await expect(
        createVerifier(provider.resolve).verify(receipt, mismatch.value),
        "receipt reused for a different " + mismatch.name,
      ).resolves.toMatchObject({
        valid: false,
        reasonCode: "ACTIVATION_RECEIPT_CONTEXT_MISMATCH",
      });
    }
  });

  it("rejects receipts that self-assert a device fingerprint without a trusted local device context", async () => {
    const receipt = await createReceipt({ deviceKeyFingerprint: "device-key-001" });
    const { provider } = authorityTrust();
    const result = await createVerifier(provider.resolve).verify(receipt, currentContext());
    expect(result).toMatchObject({ valid: false, reasonCode: "ACTIVATION_DEVICE_KEY_MISMATCH" });
  });

  it("accepts a device-bound receipt only when the host supplies the matching local key fingerprint", async () => {
    const receipt = await createReceipt({ deviceKeyFingerprint: "device-key-001" });
    const { provider } = authorityTrust();
    await expect(createVerifier(provider.resolve).verify(receipt, {
      ...currentContext(),
      deviceKeyFingerprint: "device-key-001",
    })).resolves.toEqual({ valid: true });
  });

  it("rejects activation when the finalized license itself is outside its validity window", async () => {
    const receipt = await createReceipt();
    const { provider } = authorityTrust();
    const context = currentContext();
    await expect(createVerifier(provider.resolve).verify(receipt, {
      ...context,
      licenseExpiresAt: new Date(Date.parse(context.now) - 1_000).toISOString(),
    })).resolves.toMatchObject({
      valid: false,
      reasonCode: "ACTIVATION_LICENSE_NOT_CURRENTLY_VALID",
    });
  });

  it("enforces license and receipt time windows", async () => {
    const context = currentContext();
    const expiredReceipt = await createReceipt({
      activatedAt: new Date(Date.parse(context.now) - 2 * 60 * 1000).toISOString(),
      expiresAt: new Date(Date.parse(context.now) - 1_000).toISOString(),
    });
    const { provider } = authorityTrust();
    await expect(createVerifier(provider.resolve).verify(expiredReceipt, context))
      .resolves.toMatchObject({ valid: false, reasonCode: "ACTIVATION_RECEIPT_VALIDITY_INVALID" });

    const validReceipt = await createReceipt();
    const futureReceipt = {
      ...validReceipt,
      statement: {
        ...validReceipt.statement,
        activatedAt: new Date(Date.parse(context.now) + 60_000).toISOString(),
      },
    } as ActivationReceiptV1;
    await expect(createVerifier(provider.resolve).verify(futureReceipt, context))
      .resolves.toMatchObject({ valid: false, reasonCode: "ACTIVATION_RECEIPT_VALIDITY_INVALID" });
  });

  it("allows a retired authority only for receipts signed before its retirement time", async () => {
    const receipt = await createReceipt();
    const activatedAt = receipt.statement.activatedAt;
    const { provider: retiredProvider } = authorityTrust({
      status: "retired",
      retiredAt: new Date(Date.parse(activatedAt) + 30_000).toISOString(),
    });
    await expect(createVerifier(retiredProvider.resolve).verify(receipt, currentContext()))
      .resolves.toEqual({ valid: true });

    const { provider: tooEarlyRetirement } = authorityTrust({
      status: "retired",
      retiredAt: new Date(Date.parse(activatedAt) - 30_000).toISOString(),
    });
    await expect(createVerifier(tooEarlyRetirement.resolve).verify(receipt, currentContext()))
      .resolves.toMatchObject({ valid: false, reasonCode: "ACTIVATION_AUTHORITY_RETIRED" });
  });


  it("keeps the activation authority algorithm set independent from the recipient binding algorithm set", async () => {
    const receipt = await createReceipt({
      requiredAlgorithms: [ALGORITHMS[0]!],
    });
    const { provider } = authorityTrust();
    const result = await createVerifier(provider.resolve).verify(receipt, currentContext());
    expect(result).toEqual({ valid: true });
  });

  it("rejects revoked activation authorities", async () => {
    const receipt = await createReceipt();
    const { provider } = authorityTrust({ status: "revoked" });
    const result = await createVerifier(provider.resolve).verify(receipt, currentContext());
    expect(result).toMatchObject({ valid: false, reasonCode: "ACTIVATION_AUTHORITY_REVOKED" });
  });

  it("restricts directly trusted authority entries to explicitly allowed issuer IDs", async () => {
    const receipt = await createReceipt();
    const { provider } = authorityTrust({ allowedIssuerIds: ["another-publisher"] });
    const result = await createVerifier(provider.resolve).verify(receipt, currentContext());
    expect(result).toMatchObject({
      valid: false,
      reasonCode: "ACTIVATION_AUTHORITY_NOT_ALLOWED_FOR_ISSUER",
    });
  });
  it("rejects activation signature data with inherited properties before cryptographic verification", async () => {
    const receipt = await createReceipt();
    const inheritedSignature = Object.assign(
      Object.create({ injected: true }) as JsonObject,
      receipt.authoritySignature,
    );
    const malformed: ActivationReceiptV1 = {
      ...receipt,
      authoritySignature: inheritedSignature,
    };
    const { provider } = authorityTrust();

    const result = await createVerifier(provider.resolve).verify(malformed, currentContext());
    expect(result).toMatchObject({
      valid: false,
      reasonCode: "ACTIVATION_RECEIPT_INVALID",
    });
  });

});
