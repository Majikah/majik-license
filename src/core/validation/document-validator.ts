import {
  MajikLicenseInputError,
  MajikLicenseLimitError,
  MajikLicenseSchemaError,
  MajikLicenseUnsupportedVersionError,
} from "../errors/index.js";
import { resolveLicenseLimits, type LicenseLimits } from "../limits.js";
import type { MjklicDocumentV1 } from "../types/document.js";
import type {
  FinalizationAttestationV1,
  LicenseDigest,
  MajikLicenseFinalizationStatementV1,
  MajikSignatureEnvelopeV2Data,
} from "../types/proofs.js";
import {
  assertCanonicalTimestamp,
  assertDenseArray,
  assertExactKeys,
  assertPlainRecord,
  assertString,
  cloneAndFreezeJsonObject,
} from "./guards.js";
import { validateLicensePayloadV1 } from "./payload-validator.js";

const SECRET_FIELD_PATTERNS = [
  /private.*key/,
  /key.*private/,
  /secret.*key/,
  /secret.*material/,
  /private.*material/,
  /(?:mnemonic|passphrase|password|recovery|seedphrase|seedbytes)/,
  /(?:symmetric|derived).*secret/,
  /^(?:secret|credential|token|access_token)$/,
] as const;

interface ScanBudget {
  nodesRemaining: number;
  bytesRemaining: number;
}

function stringValue(value: unknown, field: string, maximumLength: number): string {
  assertString(value, field, maximumLength);
  return value;
}

function timestampValue(value: unknown, field: string): string {
  assertCanonicalTimestamp(value, field);
  return value;
}

function assertNoUndefinedFields(record: Record<string, unknown>, field: string): void {
  for (const key of Object.keys(record)) {
    if (record[key] === undefined) {
      throw new MajikLicenseInputError(`${field}.${key} must not be undefined`, {
        context: { field: `${field}.${key}` },
      });
    }
  }
}

function consumeBytes(value: string, path: string, budget: ScanBudget): void {
  const byteLength = new TextEncoder().encode(value).byteLength;
  budget.bytesRemaining -= byteLength;
  if (budget.bytesRemaining < 0) {
    throw new MajikLicenseLimitError("License document exceeds the aggregate input byte limit", {
      context: { path: path.slice(0, 256) },
    });
  }
}

function assertNoSecretMaterial(
  value: unknown,
  limits: LicenseLimits,
  budget: ScanBudget,
  path = "document",
  seen = new WeakSet<object>(),
  depth = 0,
): void {
  if (depth > limits.maxNestingDepth) {
    throw new MajikLicenseLimitError("License document exceeds the maximum nesting depth", {
      context: { path: path.slice(0, 256), maximumDepth: limits.maxNestingDepth },
    });
  }
  budget.nodesRemaining -= 1;
  if (budget.nodesRemaining < 0) {
    throw new MajikLicenseLimitError("License document exceeds the aggregate node limit", {
      context: { maximumNodes: limits.maxNodes },
    });
  }
  if (value === null || typeof value === "boolean" || typeof value === "number") return;
  if (typeof value === "string") {
    consumeBytes(value, path, budget);
    return;
  }
  if (typeof value !== "object") return;
  if (seen.has(value)) throw new MajikLicenseInputError(`${path} contains a circular structure`);
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      assertDenseArray(value, path, limits.maxNodes);
      for (let index = 0; index < value.length; index += 1) {
        assertNoSecretMaterial(value[index], limits, budget, `${path}[${index}]`, seen, depth + 1);
      }
      return;
    }
    const record = assertPlainRecord(value, path);
    const keys = Reflect.ownKeys(record);
    if (keys.length > limits.maxNodes) {
      throw new MajikLicenseLimitError(`${path} has too many object properties`, {
        context: { path: path.slice(0, 256), maximumProperties: limits.maxNodes },
      });
    }
    for (const rawKey of keys) {
      if (typeof rawKey !== "string") {
        throw new MajikLicenseInputError(`${path} must not contain symbol keys`);
      }
      consumeBytes(rawKey, path, budget);
      const normalized = rawKey.replace(/[-_]/g, "").toLowerCase();
      if (SECRET_FIELD_PATTERNS.some((pattern) => pattern.test(normalized))) {
        throw new MajikLicenseInputError("License documents must never contain private keys, recovery material, credentials, or secrets", {
          context: { path: `${path}.${rawKey}`.slice(0, 256) },
        });
      }
      const descriptor = Object.getOwnPropertyDescriptor(record, rawKey);
      if (!descriptor || !descriptor.enumerable || !("value" in descriptor) || descriptor.get || descriptor.set) {
        throw new MajikLicenseInputError(`${path} must contain enumerable data properties only`);
      }
      assertNoSecretMaterial(descriptor.value, limits, budget, `${path}.${rawKey}`, seen, depth + 1);
    }
  } finally {
    seen.delete(value);
  }
}

function validateDigest(value: unknown, field: string): LicenseDigest {
  const digest = assertPlainRecord(value, field);
  assertExactKeys(digest, ["algorithm", "value"], field);
  assertNoUndefinedFields(digest, field);
  return Object.freeze({
    algorithm: stringValue(digest.algorithm, `${field}.algorithm`, 128),
    value: stringValue(digest.value, `${field}.value`, 512),
  });
}

function validateFinalizationAttestation(
  value: unknown,
  limits: LicenseLimits,
): FinalizationAttestationV1 {
  const attestation = assertPlainRecord(value, "proofs.finalizationAttestation");
  assertExactKeys(attestation, ["statement", "issuerSignature"], "proofs.finalizationAttestation");
  assertNoUndefinedFields(attestation, "proofs.finalizationAttestation");

  const statementRecord = assertPlainRecord(attestation.statement, "finalization.statement");
  assertExactKeys(statementRecord, [
    "protocolVersion",
    "payloadSchemaVersion",
    "containerVersion",
    "licenseId",
    "issuerId",
    "payloadDigest",
    "sealedEnvelopeDigest",
    "sealHash",
    "sealTimestamp",
    "sealedBy",
    "requiredAlgorithms",
    "finalizedAt",
  ], "finalization.statement");
  assertNoUndefinedFields(statementRecord, "finalization.statement");
  if (
    statementRecord.protocolVersion !== 1 ||
    statementRecord.payloadSchemaVersion !== 1 ||
    statementRecord.containerVersion !== 1
  ) {
    throw new MajikLicenseInputError("Unsupported finalization statement version");
  }

  assertDenseArray<unknown>(statementRecord.requiredAlgorithms, "finalization.statement.requiredAlgorithms", 64, 1);
  const requiredAlgorithms = statementRecord.requiredAlgorithms.map((algorithm, index) =>
    stringValue(algorithm, `finalization.statement.requiredAlgorithms[${index}]`, 128),
  );
  if (new Set(requiredAlgorithms).size !== requiredAlgorithms.length) {
    throw new MajikLicenseInputError("Finalization requiredAlgorithms must be unique");
  }

  const statement: MajikLicenseFinalizationStatementV1 = Object.freeze({
    protocolVersion: 1,
    payloadSchemaVersion: 1,
    containerVersion: 1,
    licenseId: stringValue(statementRecord.licenseId, "finalization.statement.licenseId", 256),
    issuerId: stringValue(statementRecord.issuerId, "finalization.statement.issuerId", 256),
    payloadDigest: validateDigest(statementRecord.payloadDigest, "finalization.statement.payloadDigest"),
    sealedEnvelopeDigest: validateDigest(statementRecord.sealedEnvelopeDigest, "finalization.statement.sealedEnvelopeDigest"),
    sealHash: validateDigest(statementRecord.sealHash, "finalization.statement.sealHash"),
    sealTimestamp: timestampValue(statementRecord.sealTimestamp, "finalization.statement.sealTimestamp"),
    sealedBy: stringValue(statementRecord.sealedBy, "finalization.statement.sealedBy", 256),
    requiredAlgorithms: Object.freeze(requiredAlgorithms),
    finalizedAt: timestampValue(statementRecord.finalizedAt, "finalization.statement.finalizedAt"),
  });

  const issuerSignature = cloneAndFreezeJsonObject(
    attestation.issuerSignature,
    limits.maxNestingDepth,
    "finalization.issuerSignature",
    limits.maxMetadataStringBytes,
  );
  if (Object.keys(issuerSignature).length === 0) {
    throw new MajikLicenseInputError("Finalization issuer signature must not be empty");
  }
  return Object.freeze({ statement, issuerSignature });
}

/** Structural V1 document validation only; does not establish issuer trust or signature validity. */
export function validateLicenseDocumentV1(
  input: unknown,
  overrides: Partial<LicenseLimits> = {},
): MjklicDocumentV1 {
  const limits = resolveLicenseLimits(overrides);
  assertNoSecretMaterial(input, limits, {
    nodesRemaining: limits.maxNodes,
    bytesRemaining: limits.maxDocumentBytes,
  });
  const document = assertPlainRecord(input, "document");
  assertExactKeys(document, ["format", "protocolVersion", "containerVersion", "payload", "proofs"], "document");
  assertNoUndefinedFields(document, "document");
  if (document.format !== "MJKLIC") {
    throw new MajikLicenseSchemaError("Document format must be MJKLIC");
  }
  if (document.protocolVersion !== 1) {
    throw new MajikLicenseUnsupportedVersionError("Unsupported MJKLIC protocol version");
  }
  if (document.containerVersion !== 1) {
    throw new MajikLicenseUnsupportedVersionError("Unsupported MJKLIC container version");
  }

  const payload = validateLicensePayloadV1(document.payload, limits);
  const proofsRecord = assertPlainRecord(document.proofs, "proofs");
  assertExactKeys(proofsRecord, ["signatureEnvelope", "finalizationAttestation"], "proofs");
  assertNoUndefinedFields(proofsRecord, "proofs");

  const envelope = cloneAndFreezeJsonObject(
    proofsRecord.signatureEnvelope,
    limits.maxNestingDepth,
    "proofs.signatureEnvelope",
    limits.maxMetadataStringBytes,
  );
  if (envelope.version !== 2) {
    throw new MajikLicenseUnsupportedVersionError("MJKLIC V1 requires a Majik Signature V2 envelope");
  }
  // maxSignatureProofs bounds the complete V2 signature-record array, including the issuer record.
  assertDenseArray<unknown>(
    envelope.signatures,
    "proofs.signatureEnvelope.signatures",
    limits.maxSignatureProofs,
    1,
  );
  const signatureEnvelope: MajikSignatureEnvelopeV2Data = Object.freeze({
    ...envelope,
    version: 2,
  });

  let finalizationAttestation: FinalizationAttestationV1 | undefined;
  if (proofsRecord.finalizationAttestation !== undefined) {
    finalizationAttestation = validateFinalizationAttestation(
      proofsRecord.finalizationAttestation,
      limits,
    );
    if (
      finalizationAttestation.statement.licenseId !== payload.licenseId ||
      finalizationAttestation.statement.issuerId !== payload.issuer.issuerId
    ) {
      throw new MajikLicenseInputError("Finalization attestation does not match the license payload");
    }
  }

  const proofs = Object.freeze({
    signatureEnvelope,
    ...(finalizationAttestation !== undefined ? { finalizationAttestation } : {}),
  });
  return Object.freeze({
    format: "MJKLIC",
    protocolVersion: 1,
    containerVersion: 1,
    payload,
    proofs,
  });
}
