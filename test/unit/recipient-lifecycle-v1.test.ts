import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MajikKey } from "@majikah/majik-key";
import { MajikSignatureEnvelopeV2 } from "@majikah/majik-signature";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { StrictJsonCodecV1 } from "../../src/serialization/json/strict-json-codec.js";
import { MajikLicenseFactory } from "../../src/factory/majik-license-factory.js";
import { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import { MajikLicenseIssuerV1Service } from "../../src/issuer/majik-license-issuer-v1-service.js";
import { MajikLicenseRecipient } from "../../src/recipient/majik-license-recipient.js";
import { MajikLicenseRecipientV1Service } from "../../src/recipient/majik-license-recipient-v1-service.js";
import { MajikKeyProviderAdapter } from "../../src/adapters/majik-key/majik-key-provider-adapter.js";
import { MajikSignatureV2Adapter } from "../../src/adapters/majik-signature/majik-signature-v2-adapter.js";
import type { SubjectKeyBinding } from "../../src/core/types/key.js";
import type { TrustedIssuerKey } from "../../src/core/types/issuer.js";
import type { LicensePayloadV1 } from "../../src/core/types/payload.js";
import {
  createSubjectEnrollmentProofInputs,
  createSubjectEnrollmentTestStateProvider,
} from "../helpers/subject-enrollment.js";

const PASSPHRASE = "majik-license-recipient-lifecycle-test";
const ISSUED_AT = new Date(Date.now() - 60_000).toISOString();
const EXPIRES_AT = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString();

let issuerKey: MajikKey;
let recipientKey: MajikKey;
let secondRecipientKey: MajikKey;
let unrelatedKey: MajikKey;
let factory: MajikLicenseFactory;
let cbor: CborXDeterministicCodec;
let issuerCrypto: MajikSignatureV2Adapter;
let issuer: MajikLicenseIssuer;
let issuerTrustKey: TrustedIssuerKey;

async function createKey(label: string): Promise<MajikKey> {
  const mnemonic = await MajikKey.generateMnemonic(128, "en");
  return MajikKey.create(mnemonic, PASSPHRASE, label);
}

const DISPLAY_METADATA = {
  software: { name: "Majik Suite", version: "4.2.0" },
  issuer: { name: "Publisher Display Name", websiteUrl: "https://example.com" },
  application: { name: "Desktop App", version: "4.2.0" },
  platform: { name: "Windows", version: "11" },
  "com.example.releaseTrack": "stable",
} as const;

function makePayload(
  bindings: readonly { subjectId: string; binding: SubjectKeyBinding }[],
  acceptancePolicy: LicensePayloadV1["acceptancePolicy"] = { mode: "all" },
): LicensePayloadV1 {
  return {
    schema: "MJKLIC-PAYLOAD",
    schemaVersion: 1,
    licenseId: "license-recipient-acceptance-" + bindings.map((item) => item.subjectId).join("-"),
    issuer: {
      issuerId: "publisher.example",
      keyId: "publisher-signing-key-01",
      signerId: issuerKey.fingerprint,
    },
    audience: ["com.publisher.desktop"],
    subjects: bindings.map(({ subjectId, binding }) => ({
      subjectId,
      acceptanceKeyBindingFingerprint: binding.fingerprint,
      keyBindings: [binding],
    })),
    entitlements: [{
      name: "feature.premium",
      scope: { kind: "license" },
      value: true,
    }],
    validity: {
      issuedAt: ISSUED_AT,
      expiresAt: EXPIRES_AT,
    },
    acceptancePolicy,
    activationPolicy: { mode: "none" },
  };
}

async function createPending(
  bindings: readonly { subjectId: string; binding: SubjectKeyBinding }[],
  acceptancePolicy: LicensePayloadV1["acceptancePolicy"] = { mode: "all" },
  metadata?: typeof DISPLAY_METADATA,
) {
  const baseDraft = MajikLicenseFactory.createDraft(makePayload(bindings, acceptancePolicy));
  const draft = metadata === undefined ? baseDraft : baseDraft.withMetadata(metadata);
  const subjectEnrollmentProofs = await createSubjectEnrollmentProofInputs(
    issuer,
    draft,
    cbor,
    {
      resolveSubjectKey: (subjectId, fingerprint) => {
        const candidates = new Map<string, MajikKey>([
          ["subject-001", recipientKey],
          ["subject-002", secondRecipientKey],
          ["subject-003", unrelatedKey],
        ]);
        const key = candidates.get(subjectId);
        return key?.fingerprint === fingerprint ? key : undefined;
      },
    },
  );
  return issuer.issue(draft, { subjectEnrollmentProofs });
}

function createRecipient(
  signingKey: MajikKey,
  trustKey: TrustedIssuerKey | null = issuerTrustKey,
  statusOverride?: "active" | "retired" | "revoked",
): MajikLicenseRecipient {
  const recipientCrypto = new MajikSignatureV2Adapter({ signingKey, cbor });
  const trustProvider = {
    resolve: async () => trustKey
      ? { ...trustKey, ...(statusOverride ? { status: statusOverride } : {}) }
      : undefined,
  };
  const service = new MajikLicenseRecipientV1Service({
    factory,
    cbor,
    signatureAdapter: recipientCrypto,
    issuerTrustProvider: trustProvider,
  });
  return new MajikLicenseRecipient(service);
}

function createKeyProvider(key: MajikKey): MajikKeyProviderAdapter {
  return new MajikKeyProviderAdapter({
    resolveKey: () => key,
  });
}

describe("MajikLicenseRecipientV1Service", () => {
  beforeAll(async () => {
    issuerKey = await createKey("MJKLIC recipient lifecycle issuer");
    recipientKey = await createKey("MJKLIC recipient lifecycle recipient");
    secondRecipientKey = await createKey("MJKLIC recipient lifecycle second recipient");
    unrelatedKey = await createKey("MJKLIC recipient lifecycle unrelated key");
    cbor = new CborXDeterministicCodec();
    factory = new MajikLicenseFactory({
      cbor,
      json: new StrictJsonCodecV1(),
    });

    const issuerKeyProvider = createKeyProvider(issuerKey);
    const [issuerBinding] = await issuerKeyProvider.getSubjectKeyBindings("issuer");
    issuerTrustKey = {
      issuerId: "publisher.example",
      keyId: "publisher-signing-key-01",
      signerId: issuerKey.fingerprint,
      keys: issuerBinding!.keys,
      status: "active",
    };

    issuerCrypto = new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor });
    const issuerService = new MajikLicenseIssuerV1Service({
      issuerId: "publisher.example",
      issuerKeyId: "publisher-signing-key-01",
      signingKey: issuerKey,
      factory,
      cbor,
      signatureAdapter: issuerCrypto,
      subjectEnrollmentStateProvider: createSubjectEnrollmentTestStateProvider(),
    });
    issuer = new MajikLicenseIssuer(issuerService);
  }, 180_000);

  afterAll(() => {
    issuerKey?.lock();
    recipientKey?.lock();
    secondRecipientKey?.lock();
    unrelatedKey?.lock();
  });

  it("verifies the trusted issuer and returns a recipient acceptance response", async () => {
    const recipientKeyProvider = createKeyProvider(recipientKey);
    const [binding] = await recipientKeyProvider.getSubjectKeyBindings("subject-001");
    const pending = await createPending([{ subjectId: "subject-001", binding: binding! }]);

    expect(pending.isPending).toBe(true);
    const accepted = await createRecipient(recipientKey).accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: recipientKeyProvider,
    });

    expect(accepted.isPending).toBe(true);
    expect(accepted.payload).toEqual(pending.payload);
    const envelope = MajikSignatureEnvelopeV2.fromJSON(
      accepted.document.proofs.signatureEnvelope,
    );
    expect(envelope.isSealed).toBe(false);
    expect(envelope.signatures).toHaveLength(2);
    expect(envelope.signatures.map((record) => record.signerId))
      .toContain(recipientKey.fingerprint);

    const collected = await issuer.collectAcceptance(pending, accepted);
    expect(collected.isPending).toBe(true);
    expect(MajikSignatureEnvelopeV2.fromJSON(
      collected.document.proofs.signatureEnvelope,
    ).signatures).toHaveLength(2);
  });

  it("preserves issuer display metadata through recipient acceptance, collection, and finalization", async () => {
    const recipientKeyProvider = createKeyProvider(recipientKey);
    const [binding] = await recipientKeyProvider.getSubjectKeyBindings("subject-001");
    const pending = await createPending(
      [{ subjectId: "subject-001", binding: binding! }],
      { mode: "all" },
      DISPLAY_METADATA,
    );

    expect(pending.metadata).toEqual(DISPLAY_METADATA);
    const accepted = await createRecipient(recipientKey).accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: recipientKeyProvider,
    });
    expect(accepted.metadata).toEqual(DISPLAY_METADATA);

    const recipientEditedMetadata = accepted.withMetadata({
      ...DISPLAY_METADATA,
      issuer: { name: "Recipient-supplied display name" },
    });
    const collected = await issuer.collectAcceptance(pending, recipientEditedMetadata);
    expect(collected.metadata).toEqual(DISPLAY_METADATA);

    const finalized = await issuer.finalize(collected);
    expect(finalized.isFinalized).toBe(true);
    expect(finalized.metadata).toEqual(DISPLAY_METADATA);
    expect(finalized.payload).toEqual(pending.payload);
  });

  it("rejects an issuer that is not independently trusted", async () => {
    const recipientKeyProvider = createKeyProvider(recipientKey);
    const [binding] = await recipientKeyProvider.getSubjectKeyBindings("subject-001");
    const pending = await createPending([{ subjectId: "subject-001", binding: binding! }]);

    await expect(createRecipient(recipientKey, null).accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: recipientKeyProvider,
    })).rejects.toThrow(/not present in the configured trust store/i);
  });

  it("rejects a trust record with a different issuer signer identity", async () => {
    const recipientKeyProvider = createKeyProvider(recipientKey);
    const [binding] = await recipientKeyProvider.getSubjectKeyBindings("subject-001");
    const pending = await createPending([{ subjectId: "subject-001", binding: binding! }]);
    const mismatchedTrust: TrustedIssuerKey = {
      ...issuerTrustKey,
      signerId: "different-trusted-signer",
    };

    await expect(createRecipient(recipientKey, mismatchedTrust).accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: recipientKeyProvider,
    })).rejects.toThrow(/does not match the independently trusted issuer key/i);
  });

  it("rejects retired or revoked issuer keys for a new acceptance operation", async () => {
    const recipientKeyProvider = createKeyProvider(recipientKey);
    const [binding] = await recipientKeyProvider.getSubjectKeyBindings("subject-001");
    const pending = await createPending([{ subjectId: "subject-001", binding: binding! }]);

    await expect(createRecipient(recipientKey, issuerTrustKey, "retired").accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: recipientKeyProvider,
    })).rejects.toThrow(/requires an active issuer trust key/i);

    await expect(createRecipient(recipientKey, issuerTrustKey, "revoked").accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: recipientKeyProvider,
    })).rejects.toThrow(/requires an active issuer trust key/i);
  });

  it("verifies a previously accepted recipient before appending a second subject response", async () => {
    const firstProvider = createKeyProvider(recipientKey);
    const secondProvider = createKeyProvider(secondRecipientKey);
    const [firstBinding] = await firstProvider.getSubjectKeyBindings("subject-001");
    const [secondBinding] = await secondProvider.getSubjectKeyBindings("subject-002");
    const pending = await createPending([
      { subjectId: "subject-001", binding: firstBinding! },
      { subjectId: "subject-002", binding: secondBinding! },
    ]);

    const acceptedByFirst = await createRecipient(recipientKey).accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: firstProvider,
    });
    const acceptedByBoth = await createRecipient(secondRecipientKey).accept(acceptedByFirst, {
      subjectId: "subject-002",
      audience: "com.publisher.desktop",
      keyProvider: secondProvider,
    });
    expect(MajikSignatureEnvelopeV2.fromJSON(
      acceptedByBoth.document.proofs.signatureEnvelope,
    ).signatures).toHaveLength(3);

    const collectedFirst = await issuer.collectAcceptance(pending, acceptedByFirst);
    const collectedBoth = await issuer.collectAcceptance(collectedFirst, acceptedByBoth);
    expect(MajikSignatureEnvelopeV2.fromJSON(
      collectedBoth.document.proofs.signatureEnvelope,
    ).signatures).toHaveLength(3);
    expect((await issuer.finalize(collectedBoth)).isFinalized).toBe(true);
  });

  it("merges independent recipient responses from the same pending base and finalizes at threshold", async () => {
    const firstProvider = createKeyProvider(recipientKey);
    const secondProvider = createKeyProvider(secondRecipientKey);
    const thirdProvider = createKeyProvider(unrelatedKey);
    const [firstBinding] = await firstProvider.getSubjectKeyBindings("subject-001");
    const [secondBinding] = await secondProvider.getSubjectKeyBindings("subject-002");
    const [thirdBinding] = await thirdProvider.getSubjectKeyBindings("subject-003");

    const pending = await createPending([
      { subjectId: "subject-001", binding: firstBinding! },
      { subjectId: "subject-002", binding: secondBinding! },
      { subjectId: "subject-003", binding: thirdBinding! },
    ], { mode: "threshold", threshold: 2 });
    expect(pending.isPending).toBe(true);

    // Each recipient independently signs the original pending document. Neither
    // response contains the other recipient's acceptance record.
    const firstResponse = await createRecipient(recipientKey).accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: firstProvider,
    });
    const secondResponse = await createRecipient(secondRecipientKey).accept(pending, {
      subjectId: "subject-002",
      audience: "com.publisher.desktop",
      keyProvider: secondProvider,
    });

    const firstResponseSigners = MajikSignatureEnvelopeV2.fromJSON(
      firstResponse.document.proofs.signatureEnvelope,
    ).signatures.map((record) => record.signerId);
    const secondResponseSigners = MajikSignatureEnvelopeV2.fromJSON(
      secondResponse.document.proofs.signatureEnvelope,
    ).signatures.map((record) => record.signerId);
    expect(firstResponseSigners).toHaveLength(2);
    expect(firstResponseSigners).toContain(recipientKey.fingerprint);
    expect(firstResponseSigners).not.toContain(secondRecipientKey.fingerprint);
    expect(secondResponseSigners).toHaveLength(2);
    expect(secondResponseSigners).toContain(secondRecipientKey.fingerprint);
    expect(secondResponseSigners).not.toContain(recipientKey.fingerprint);

    const collectedFirst = await issuer.collectAcceptance(pending, firstResponse);
    expect(collectedFirst.isPending).toBe(true);
    await expect(issuer.finalize(collectedFirst))
      .rejects.toThrow(/acceptance threshold has not been reached/i);

    // Collect the second response even though it was prepared from the same
    // original pending base. The issuer must merge only its new verified record.
    const collectedBoth = await issuer.collectAcceptance(collectedFirst, secondResponse);
    const mergedSigners = MajikSignatureEnvelopeV2.fromJSON(
      collectedBoth.document.proofs.signatureEnvelope,
    ).signatures.map((record) => record.signerId);
    expect(mergedSigners).toHaveLength(3);
    expect(mergedSigners).toContain(issuerKey.fingerprint);
    expect(mergedSigners).toContain(recipientKey.fingerprint);
    expect(mergedSigners).toContain(secondRecipientKey.fingerprint);
    expect(mergedSigners).not.toContain(unrelatedKey.fingerprint);

    const finalized = await issuer.finalize(collectedBoth);
    expect(finalized.isFinalized).toBe(true);
    expect(MajikSignatureEnvelopeV2.fromJSON(
      finalized.document.proofs.signatureEnvelope,
    ).isSealed).toBe(true);

    // All inputs remain immutable snapshots; merging does not mutate either
    // recipient's response or the previously collected pending document.
    expect(MajikSignatureEnvelopeV2.fromJSON(
      firstResponse.document.proofs.signatureEnvelope,
    ).signatures).toHaveLength(2);
    expect(MajikSignatureEnvelopeV2.fromJSON(
      secondResponse.document.proofs.signatureEnvelope,
    ).signatures).toHaveLength(2);
    expect(MajikSignatureEnvelopeV2.fromJSON(
      collectedFirst.document.proofs.signatureEnvelope,
    ).signatures).toHaveLength(2);
  });

  it("rejects a license issued for a different application audience", async () => {
    const recipientKeyProvider = createKeyProvider(recipientKey);
    const [binding] = await recipientKeyProvider.getSubjectKeyBindings("subject-001");
    const pending = await createPending([{ subjectId: "subject-001", binding: binding! }]);

    expect(() => createRecipient(recipientKey).accept(pending, {
      subjectId: "subject-001",
      audience: "com.other.application",
      keyProvider: recipientKeyProvider,
    })).toThrow(/not issued for the requested application audience/i);
  });

  it("rejects a mutated issuer-signed payload before signing", async () => {
    const recipientKeyProvider = createKeyProvider(recipientKey);
    const [binding] = await recipientKeyProvider.getSubjectKeyBindings("subject-001");
    const pending = await createPending([{ subjectId: "subject-001", binding: binding! }]);
    const mutated = factory.fromJSON({
      ...pending.document,
      payload: {
        ...pending.payload,
        entitlements: [],
      },
    });

    await expect(createRecipient(recipientKey).accept(mutated, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: recipientKeyProvider,
    })).rejects.toThrow(/issuer license-payload signature verification failed/i);
  });

  it("requires the local provider binding to match the issuer-designated subject key", async () => {
    const recipientKeyProvider = createKeyProvider(recipientKey);
    const [binding] = await recipientKeyProvider.getSubjectKeyBindings("subject-001");
    const pending = await createPending([{ subjectId: "subject-001", binding: binding! }]);

    await expect(createRecipient(unrelatedKey).accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: createKeyProvider(unrelatedKey),
    })).rejects.toThrow(/local key provider must resolve exactly one key/i);
  });

  it("refuses to accept the same pending license twice for one subject", async () => {
    const recipientKeyProvider = createKeyProvider(recipientKey);
    const [binding] = await recipientKeyProvider.getSubjectKeyBindings("subject-001");
    const pending = await createPending([{ subjectId: "subject-001", binding: binding! }]);
    const recipient = createRecipient(recipientKey);
    const accepted = await recipient.accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: recipientKeyProvider,
    });

    await expect(recipient.accept(accepted, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: recipientKeyProvider,
    })).rejects.toThrow(/already accepted/i);
  });

  it("does not allow a signing adapter for one subject to sign as another requested subject", async () => {
    const firstProvider = createKeyProvider(recipientKey);
    const secondProvider = createKeyProvider(secondRecipientKey);
    const [firstBinding] = await firstProvider.getSubjectKeyBindings("subject-001");
    const [secondBinding] = await secondProvider.getSubjectKeyBindings("subject-002");
    const pending = await createPending([
      { subjectId: "subject-001", binding: firstBinding! },
      { subjectId: "subject-002", binding: secondBinding! },
    ]);

    await expect(createRecipient(recipientKey).accept(pending, {
      subjectId: "subject-002",
      audience: "com.publisher.desktop",
      keyProvider: secondProvider,
    })).rejects.toThrow(/did not append exactly the requested subject/i);
  });

  it("rejects an acceptance timestamp before license issuance", async () => {
    const recipientKeyProvider = createKeyProvider(recipientKey);
    const [binding] = await recipientKeyProvider.getSubjectKeyBindings("subject-001");
    const pending = await createPending([{ subjectId: "subject-001", binding: binding! }]);

    await expect(createRecipient(recipientKey).accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: recipientKeyProvider,
      acceptedAt: new Date(Date.parse(ISSUED_AT) - 1).toISOString(),
    })).rejects.toThrow(/precedes license issuance/i);
  });

  it("rejects a recipient acceptance timestamp outside license validity", async () => {
    const recipientKeyProvider = createKeyProvider(recipientKey);
    const [binding] = await recipientKeyProvider.getSubjectKeyBindings("subject-001");
    const pending = await createPending([{ subjectId: "subject-001", binding: binding! }]);

    await expect(createRecipient(recipientKey).accept(pending, {
      subjectId: "subject-001",
      audience: "com.publisher.desktop",
      keyProvider: recipientKeyProvider,
      acceptedAt: new Date(Date.now() + 60_000).toISOString(),
    })).rejects.toThrow(/must not be in the future/i);
  });
});
