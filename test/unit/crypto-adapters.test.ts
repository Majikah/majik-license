import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MajikKey, type KeyId } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  MajikSignatureEnvelopeV2,
  MajikSignatureRecordV2,
  getSignatureAlgorithm,
} from "@majikah/majik-signature";
import { CborXDeterministicCodec, MJKLIC_V1_CBOR_OPTIONS, toCborValue } from "../../src/core/cbor/index.js";
import {
  MJKLIC_V1_ACCEPTANCE_DOMAIN,
  MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN,
  MJKLIC_V1_FINALIZATION_DOMAIN,
  MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
} from "../../src/protocol/v1/canonical.js";
import { MajikKeyProviderAdapter } from "../../src/adapters/majik-key/majik-key-provider-adapter.js";
import { MajikSignatureV2Adapter } from "../../src/adapters/majik-signature/majik-signature-v2-adapter.js";
import { toMajikSignatureEnvelopeV2Data, toMajikSignatureRecordJsonObject } from "../../src/adapters/majik-signature/sdk-data.js";
import type { SignerDescriptor } from "../../src/core/types/key.js";
import type { MajikLicenseFinalizationStatementV1, MajikSignatureEnvelopeV2Data } from "../../src/core/types/proofs.js";
import type { JsonObject, JsonValue } from "../../src/core/types/common.js";
import { isJsonObjectValue } from "../../src/core/validation/guards.js";
import { toMajikKeyIds } from "../../src/adapters/majik-signature/key-ids.js";

const passphrase = "majik-license-adapter-test-passphrase";
const ALGORITHMS: readonly KeyId[] = toMajikKeyIds(DEFAULT_SIGNATURE_ALGORITHMS);

let issuerKey: MajikKey;
let recipientKey: MajikKey;
let strangerKey: MajikKey;

async function createKey(label: string): Promise<MajikKey> {
  const mnemonic = await MajikKey.generateMnemonic(128, "en");
  return MajikKey.create(mnemonic, passphrase, label);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(value: string): Uint8Array {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, (character) => character.charCodeAt(0));
}

function signerDescriptor(key: MajikKey, algorithms: readonly string[] = ALGORITHMS): SignerDescriptor {
  return {
    signerId: key.fingerprint,
    keys: algorithms.map((algorithmId) => {
      const keyId = toMajikKeyIds([algorithmId])[0];
      if (keyId === undefined) throw new Error(`No MajikKey identifier resolved for ${algorithmId}`);
      return {
        keyId,
        algorithmId,
        encoding: "base64url",
        publicKey: bytesToBase64Url(key.getPublicKey(keyId)),
      };
    }),
  };
}

function asJsonObject(value: JsonValue | undefined, field: string): JsonObject {
  if (value === undefined || !isJsonObjectValue(value)) {
    throw new Error(field + " must be a JSON object");
  }
  return value;
}

function isJsonArrayValue(value: JsonValue): value is readonly JsonValue[] {
  return Array.isArray(value);
}

function asJsonArray(value: JsonValue | undefined, field: string): readonly JsonValue[] {
  if (value === undefined || !isJsonArrayValue(value)) {
    throw new Error(field + " must be a JSON array");
  }
  return value;
}

function stripOneSignatureComponent(
  envelope: MajikSignatureEnvelopeV2Data,
  signerId: string,
): MajikSignatureEnvelopeV2Data {
  let found = false;
  const records = asJsonArray(envelope["signatures"], "signatureEnvelope.signatures");
  const signatures = records.map((value) => {
    const record = asJsonObject(value, "signature record");
    if (record["signerId"] !== signerId) return record;
    const components = asJsonArray(record["signatures"], "signature record signatures");
    if (components.length < 2) throw new Error("Expected a hybrid signature record");
    found = true;
    return { ...record, signatures: components.slice(0, -1) };
  });
  if (!found) throw new Error("Expected the requested signer record");
  return { ...envelope, signatures };
}

describe("cryptographic SDK conversion boundaries", () => {
  it("validates, detaches, and freezes Majik Signature JSON values", () => {
    const source = {
      version: 2,
      signatures: [{ signerId: "publisher-key", signatures: [{ alg: "classic:ed25519" }] }],
    };
    const envelope = toMajikSignatureEnvelopeV2Data(source);
    const record = toMajikSignatureRecordJsonObject(source.signatures[0]);

    expect(envelope).not.toBe(source);
    expect(Object.isFrozen(envelope)).toBe(true);
    const signatures = envelope.signatures;
    expect(Array.isArray(signatures)).toBe(true);
    if (!Array.isArray(signatures)) throw new Error("Expected signature array");
    expect(Object.isFrozen(signatures)).toBe(true);
    expect(Object.isFrozen(signatures[0])).toBe(true);
    expect(record).not.toBe(source.signatures[0]);
    expect(Object.isFrozen(record)).toBe(true);
    expect(() => toMajikSignatureEnvelopeV2Data({ version: 1 })).toThrow(/version 2/i);
    expect(() => toMajikSignatureRecordJsonObject(Object.defineProperty({}, "signerId", {
      enumerable: true,
      get: () => "not-data",
    }))).toThrow(/accessors|data properties/i);
  });

  it("converts external SDK data to bounded CBOR values without retaining mutable byte arrays", () => {
    const originalBytes = new Uint8Array([1, 2, 3]);
    const source = {
      publicKey: originalBytes,
      metadata: new Map<string, unknown>([["label", "publisher"]]),
    };
    const converted = toCborValue(source);
    if (converted === null || typeof converted !== "object" || Array.isArray(converted) ||
        !("publicKey" in converted) || !("metadata" in converted)) {
      throw new Error("Expected a CBOR object value");
    }

    const publicKey = converted.publicKey;
    expect(publicKey).toBeInstanceOf(Uint8Array);
    if (!(publicKey instanceof Uint8Array)) throw new Error("Expected a CBOR byte string");
    expect(publicKey).not.toBe(originalBytes);
    expect(publicKey).toEqual(originalBytes);

    const metadata = converted.metadata;
    expect(metadata).toBeInstanceOf(Map);
    if (!(metadata instanceof Map)) throw new Error("Expected a CBOR map");
    expect(metadata.get("label")).toBe("publisher");

    const circular: { self?: unknown } = {};
    circular.self = circular;
    expect(() => toCborValue(circular)).toThrow(/circular/i);
    expect(() => toCborValue({ value: Number.NaN })).toThrow(/safe integer/i);
    expect(() => toCborValue(new Map<unknown, unknown>([[1, "not-a-text-key"]])))
      .toThrow(/map keys must be strings/i);
  });
});

describe("concrete Majik crypto adapters", () => {
  beforeAll(async () => {
    issuerKey = await createKey("MJKLIC adapter issuer");
    recipientKey = await createKey("MJKLIC adapter recipient");
    strangerKey = await createKey("MJKLIC adapter stranger");
  }, 120_000);

  afterAll(() => {
    issuerKey?.lock();
    recipientKey?.lock();
    strangerKey?.lock();
  });

  it("publishes only the configured public keys and signs local proof bytes without exporting secrets", async () => {
    const provider = new MajikKeyProviderAdapter({
      resolveKey: (subjectId) => subjectId === "subject-001" ? recipientKey : undefined,
    });
    const [binding] = await provider.getSubjectKeyBindings("subject-001");

    expect(binding?.fingerprint).toBe(recipientKey.fingerprint);
    expect(binding?.keys.map((key) => key.algorithmId)).toEqual(ALGORITHMS);
    expect(binding?.keys.every((key) => key.encoding === "base64url")).toBe(true);
    expect(JSON.stringify(binding)).not.toMatch(/private|secret|mnemonic/i);

    const message = new TextEncoder().encode("MJKLIC:SUBJECT-PROOF:V1\0challenge");
    const keypair = recipientKey.getKeypair(ALGORITHMS[0]!);
    const secretBefore = Uint8Array.from(keypair.private);
    const components = await provider.sign({
      subjectId: "subject-001",
      keyFingerprint: recipientKey.fingerprint,
      message,
      requiredAlgorithms: ALGORITHMS,
      purpose: "subject-proof",
    });

    expect(components.map((component) => component.algorithmId)).toEqual(ALGORITHMS);
    expect(Array.from(keypair.private)).toEqual(Array.from(secretBefore));
    secretBefore.fill(0);
    for (const component of components) {
      const handler = getSignatureAlgorithm(component.algorithmId);
      const publicKey = binding!.keys.find((key) => key.algorithmId === component.algorithmId)!;
      expect(handler).toBeDefined();
      await expect(handler!.verify({
        message,
        signature: base64UrlToBytes(component.signature),
        publicKey: base64UrlToBytes(publicKey.publicKey),
      })).resolves.toBe(true);
    }
  });

  it("rejects key fingerprint substitution and incomplete local key availability", async () => {
    const provider = new MajikKeyProviderAdapter({
      resolveKey: () => recipientKey,
    });

    await expect(provider.sign({
      subjectId: "subject-001",
      keyFingerprint: issuerKey.fingerprint,
      message: new Uint8Array([1]),
      requiredAlgorithms: ALGORITHMS,
      purpose: "recipient-acceptance",
    })).rejects.toThrow(/fingerprint/i);

    const missingProvider = new MajikKeyProviderAdapter({
      resolveKey: () => undefined,
    });
    await expect(missingProvider.getSubjectKeyBindings("subject-unknown"))
      .rejects.toThrow(/no local MajikKey/i);
  });

  it("creates a V2 issuer policy, appends a purpose-specific recipient record, and verifies each record separately", async () => {
    const cbor = new CborXDeterministicCodec();
    const issuer = new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor });
    const recipient = new MajikSignatureV2Adapter({ signingKey: recipientKey, cbor });
    const verifier = new MajikSignatureV2Adapter({ cbor });
    const allowlist = [signerDescriptor(issuerKey), signerDescriptor(recipientKey)];
    const issuerPayload = new TextEncoder().encode("canonical-license-payload");
    const issued = await issuer.sign({
      payload: issuerPayload,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      signerAllowlist: allowlist,
    });

    const parsedIssued = MajikSignatureEnvelopeV2.fromJSON(issued);
    expect(parsedIssued.policy?.algorithms).toEqual({ mode: "issuer" });
    const policy = parsedIssued.policy;
    expect(policy?.signers.mode).toBe("allowlist");
    expect(policy?.signers.mode === "allowlist"
      ? policy.signers.allowedSigners.map((signer) => signer.signerId).sort()
      : []).toEqual([issuerKey.fingerprint, recipientKey.fingerprint].sort());

    const acceptedAt = "2026-12-22T10:00:00.000Z";
    const acceptanceStatement = {
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 1,
      purpose: "accept-license",
      licenseId: "license-adapter-test",
      issuerId: "publisher.example",
      issuerKeyId: "issuer-key-1",
      payloadDigest: { algorithm: "sha-256", value: "a".repeat(64) },
      audience: ["com.publisher.desktop"],
      subjectId: "subject-001",
      subjectKeyFingerprint: recipientKey.fingerprint,
      requiredAlgorithms: ALGORITHMS,
      acceptedAt,
    };
    const acceptanceBytes = cbor.encode(
      acceptanceStatement as never,
      MJKLIC_V1_CBOR_OPTIONS,
    );
    await expect(recipient.appendSignature(issued, {
      payload: issuerPayload,
      domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
      requiredAlgorithms: [ALGORITHMS[0]!],
      signerAllowlist: allowlist,
    })).rejects.toThrow();

    const pendingResponse = await recipient.appendSignature(issued, {
      payload: acceptanceBytes,
      domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      signerAllowlist: allowlist,
      timestamp: acceptedAt,
    });

    await expect(verifier.verify({
      envelope: pendingResponse,
      payload: issuerPayload,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      expectedSigner: signerDescriptor(issuerKey),
    })).resolves.toBe(true);

    await expect(verifier.verify({
      envelope: pendingResponse,
      payload: issuerPayload,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms: [ALGORITHMS[0]!],
      expectedSigner: signerDescriptor(issuerKey, [ALGORITHMS[0]!]),
    })).resolves.toBe(false);

    await expect(verifier.verify({
      envelope: pendingResponse,
      payload: acceptanceBytes,
      domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      expectedSigner: signerDescriptor(recipientKey),
      expectedTimestamp: acceptedAt,
    })).resolves.toBe(true);

    await expect(recipient.verify({
      envelope: pendingResponse,
      payload: acceptanceBytes,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      expectedSigner: signerDescriptor(recipientKey),
      expectedTimestamp: acceptedAt,
    })).resolves.toBe(false);

    await expect(recipient.verify({
      envelope: pendingResponse,
      payload: acceptanceBytes,
      domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      expectedSigner: signerDescriptor(strangerKey),
      expectedTimestamp: acceptedAt,
    })).resolves.toBe(false);

    const sealed = await issuer.seal(pendingResponse, issuerKey.fingerprint);
    await expect(issuer.verifySeal(sealed.envelope)).resolves.toBe(true);
    await expect(recipient.appendSignature(sealed.envelope, {
      payload: acceptanceBytes,
      domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      signerAllowlist: allowlist,
      timestamp: acceptedAt,
    })).rejects.toThrow(/sealed/i);
  });

  it("rejects hybrid issuer or recipient records after any required signature component is stripped", async () => {
    const cbor = new CborXDeterministicCodec();
    const issuer = new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor });
    const recipient = new MajikSignatureV2Adapter({ signingKey: recipientKey, cbor });
    const verifier = new MajikSignatureV2Adapter({ cbor });
    const allowlist = [signerDescriptor(issuerKey), signerDescriptor(recipientKey)];
    const payload = new TextEncoder().encode("hybrid component stripping must fail closed");
    const acceptedAt = "2026-12-23T11:00:00.000Z";
    const issued = await issuer.sign({
      payload,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      signerAllowlist: allowlist,
      timestamp: "2026-12-23T10:59:00.000Z",
    });
    const accepted = await recipient.appendSignature(issued, {
      payload,
      domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      signerAllowlist: allowlist,
      timestamp: acceptedAt,
    });

    const roles = [
      { signer: issuerKey, domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN },
      { signer: recipientKey, domain: MJKLIC_V1_ACCEPTANCE_DOMAIN },
    ] as const;
    for (const role of roles) {
      const stripped = stripOneSignatureComponent(accepted, role.signer.fingerprint);
      await expect(verifier.verify({
        envelope: stripped,
        payload,
        domain: role.domain,
        requiredAlgorithms: ALGORITHMS,
        expectedSigner: signerDescriptor(role.signer),
      }), role.signer.fingerprint).resolves.toBe(false);
    }
  });
  it("supports an issuer-selected non-default signature profile", async () => {
    const cbor = new CborXDeterministicCodec();
    const algorithms = ["classic:ed25519"];
    const issuer = new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor });
    const verifier = new MajikSignatureV2Adapter({ cbor });
    const allowlist = [signerDescriptor(issuerKey, algorithms)];
    const payload = new TextEncoder().encode("single-algorithm-license-payload");

    const envelope = await issuer.sign({
      payload,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms: algorithms,
      signerAllowlist: allowlist,
    });

    await expect(verifier.verify({
      envelope,
      payload,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms: algorithms,
      expectedSigner: signerDescriptor(issuerKey, algorithms),
    })).resolves.toBe(true);
  });

  it("signs the detached finalization statement with the exact selected algorithm set", async () => {
    const cbor = new CborXDeterministicCodec();
    const issuer = new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor });
    const statement: MajikLicenseFinalizationStatementV1 = {
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 1,
      licenseId: "license-finalization-test",
      issuerId: "publisher.example",
      payloadDigest: { algorithm: "sha-256", value: "1".repeat(64) },
      sealedEnvelopeDigest: { algorithm: "sha-256", value: "2".repeat(64) },
      sealHash: { algorithm: "sha-256", value: "3".repeat(64) },
      sealTimestamp: "2026-12-22T10:01:00.000Z",
      sealedBy: issuerKey.fingerprint,
      requiredAlgorithms: ALGORITHMS,
      finalizedAt: "2026-12-22T10:02:00.000Z",
    };

    const json = await issuer.signFinalization(statement, ALGORITHMS);
    const record = MajikSignatureRecordV2.fromJSON(json as never);
    const statementBytes = cbor.encode(statement as never, MJKLIC_V1_CBOR_OPTIONS);
    const domain = new TextEncoder().encode(MJKLIC_V1_FINALIZATION_DOMAIN);
    const message = new Uint8Array(domain.byteLength + statementBytes.byteLength);
    message.set(domain);
    message.set(statementBytes, domain.byteLength);

    const expectedSigner = MajikSignatureRecordV2.expectedSignerFromKey(
      issuerKey,
      ALGORITHMS,
    );
    const verification = await MajikSignatureRecordV2.verify(
      message,
      record,
      expectedSigner,
      { requiredAlgorithms: ALGORITHMS },
    );
    expect(verification.valid).toBe(true);
    expect(record.toJSON().timestamp).toBe(statement.finalizedAt);
  });

  it("rejects cross-purpose reuse across issuer, acceptance, finalization, and activation domains", async () => {
    const cbor = new CborXDeterministicCodec();
    const issuer = new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor });
    const recipient = new MajikSignatureV2Adapter({ signingKey: recipientKey, cbor });
    const verifier = new MajikSignatureV2Adapter({ cbor });
    const algorithms = ["classic:ed25519"];
    const allowlist = [signerDescriptor(issuerKey, algorithms), signerDescriptor(recipientKey, algorithms)];
    const sharedPayload = new TextEncoder().encode("identical bytes must remain purpose-bound");
    const issuedAt = "2026-12-23T10:00:00.000Z";
    const acceptedAt = "2026-12-23T10:01:00.000Z";
    const activationAt = "2026-12-23T10:02:00.000Z";
    const finalizedAt = "2026-12-23T10:03:00.000Z";
    const domains = [
      MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      MJKLIC_V1_ACCEPTANCE_DOMAIN,
      MJKLIC_V1_FINALIZATION_DOMAIN,
      MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN,
    ] as const;

    const issued = await issuer.sign({
      payload: sharedPayload,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms: algorithms,
      signerAllowlist: allowlist,
      timestamp: issuedAt,
    });
    const accepted = await recipient.appendSignature(issued, {
      payload: sharedPayload,
      domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
      requiredAlgorithms: algorithms,
      signerAllowlist: allowlist,
      timestamp: acceptedAt,
    });

    const embeddedRecords = [
      {
        name: "issuer payload signature",
        signer: issuerKey,
        timestamp: issuedAt,
        domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      },
      {
        name: "recipient acceptance signature",
        signer: recipientKey,
        timestamp: acceptedAt,
        domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
      },
    ] as const;

    for (const candidate of embeddedRecords) {
      await expect(verifier.verify({
        envelope: accepted,
        payload: sharedPayload,
        domain: candidate.domain,
        requiredAlgorithms: algorithms,
        expectedSigner: signerDescriptor(candidate.signer, algorithms),
        expectedTimestamp: candidate.timestamp,
      }), candidate.name).resolves.toBe(true);

      for (const otherDomain of domains) {
        if (otherDomain === candidate.domain) continue;
        await expect(verifier.verify({
          envelope: accepted,
          payload: sharedPayload,
          domain: otherDomain,
          requiredAlgorithms: algorithms,
          expectedSigner: signerDescriptor(candidate.signer, algorithms),
          expectedTimestamp: candidate.timestamp,
        }), `${candidate.name} reused under ${otherDomain}`).resolves.toBe(false);
      }
    }

    const finalizationStatement: MajikLicenseFinalizationStatementV1 = {
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 1,
      licenseId: "license-domain-isolation",
      issuerId: "publisher.example",
      payloadDigest: { algorithm: "sha-256", value: "1".repeat(64) },
      sealedEnvelopeDigest: { algorithm: "sha-256", value: "2".repeat(64) },
      sealHash: { algorithm: "sha-256", value: "3".repeat(64) },
      sealTimestamp: finalizedAt,
      sealedBy: issuerKey.fingerprint,
      requiredAlgorithms: algorithms,
      finalizedAt,
    };
    const finalizationRecord = await issuer.signFinalization(
      finalizationStatement,
      algorithms,
    );
    const finalizationPayload = cbor.encode(
      finalizationStatement as never,
      MJKLIC_V1_CBOR_OPTIONS,
    );

    const activationEnvelope = await issuer.sign({
      payload: sharedPayload,
      domain: MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN,
      requiredAlgorithms: algorithms,
      signerAllowlist: [signerDescriptor(issuerKey, algorithms)],
      timestamp: activationAt,
    });
    const activationRecord = MajikSignatureEnvelopeV2.fromJSON(activationEnvelope)
      .signatures.find((record) => record.signerId === issuerKey.fingerprint)
      ?.toJSON();
    if (!activationRecord) throw new Error("Expected the activation-purpose issuer signature");

    const detachedRecords = [
      {
        name: "finalization attestation signature",
        record: finalizationRecord,
        payload: finalizationPayload,
        timestamp: finalizedAt,
        domain: MJKLIC_V1_FINALIZATION_DOMAIN,
      },
      {
        name: "activation receipt signature",
        record: activationRecord,
        payload: sharedPayload,
        timestamp: activationAt,
        domain: MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN,
      },
    ] as const;

    for (const candidate of detachedRecords) {
      await expect(verifier.verifyDetached({
        record: toMajikSignatureRecordJsonObject(candidate.record),
        payload: candidate.payload,
        domain: candidate.domain,
        requiredAlgorithms: algorithms,
        expectedSigner: signerDescriptor(issuerKey, algorithms),
        expectedTimestamp: candidate.timestamp,
      }), candidate.name).resolves.toBe(true);

      for (const otherDomain of domains) {
        if (otherDomain === candidate.domain) continue;
        await expect(verifier.verifyDetached({
          record: toMajikSignatureRecordJsonObject(candidate.record),
          payload: candidate.payload,
          domain: otherDomain,
          requiredAlgorithms: algorithms,
          expectedSigner: signerDescriptor(issuerKey, algorithms),
          expectedTimestamp: candidate.timestamp,
        }), `${candidate.name} reused under ${otherDomain}`).resolves.toBe(false);
      }
    }
  });

  it("rejects a foreign-protocol signature when the same bytes are verified as an MJKLIC payload", async () => {
    const cbor = new CborXDeterministicCodec();
    const issuer = new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor });
    const verifier = new MajikSignatureV2Adapter({ cbor });
    const algorithms = ["classic:ed25519"];
    const payload = new TextEncoder().encode("same bytes, different protocol purpose");
    const foreignProtocolDomain = "EXAMPLE-OTHER-PROTOCOL:MESSAGE:V1\0";
    const envelope = await issuer.sign({
      payload,
      domain: foreignProtocolDomain,
      requiredAlgorithms: algorithms,
      signerAllowlist: [signerDescriptor(issuerKey, algorithms)],
    });

    await expect(verifier.verify({
      envelope,
      payload,
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms: algorithms,
      expectedSigner: signerDescriptor(issuerKey, algorithms),
    })).resolves.toBe(false);

    await expect(verifier.verify({
      envelope,
      payload,
      domain: foreignProtocolDomain,
      requiredAlgorithms: algorithms,
      expectedSigner: signerDescriptor(issuerKey, algorithms),
    })).resolves.toBe(true);
  });

  it("requires explicit experimental-algorithm opt-in and refuses an unlisted signer", async () => {
    const cbor = new CborXDeterministicCodec();
    const issuer = new MajikSignatureV2Adapter({ signingKey: issuerKey, cbor });
    expect(() => issuer.resolveAlgorithms({
      requested: ["pq:falcon-512"],
    })).toThrow(/experimental/i);

    const allowlist = [signerDescriptor(issuerKey)];
    const envelope = await issuer.sign({
      payload: new Uint8Array([1, 2, 3]),
      domain: MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      signerAllowlist: allowlist,
    });
    const stranger = new MajikSignatureV2Adapter({ signingKey: strangerKey, cbor });
    await expect(stranger.appendSignature(envelope, {
      payload: new Uint8Array([4]),
      domain: MJKLIC_V1_ACCEPTANCE_DOMAIN,
      requiredAlgorithms: ALGORITHMS,
      signerAllowlist: [...allowlist, signerDescriptor(strangerKey)],
    })).rejects.toThrow();
  });
});
