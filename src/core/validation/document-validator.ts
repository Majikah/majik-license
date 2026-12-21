import { MajikLicenseInputError } from "../errors/index.js";
import { resolveLicenseLimits, type LicenseLimits } from "../limits.js";
import type { MjklicDocumentV1 } from "../types/document.js";
import type { FinalizationAttestationV1 } from "../types/proofs.js";
import { assertExactKeys, assertPlainRecord, assertString, cloneAndFreezeJson } from "./guards.js";
import { validateLicensePayloadV1 } from "./payload-validator.js";

const SECRET_FIELD_NAMES = new Set([
  "privatekey", "privatekeys", "privatematerial", "privatekeybytes",
  "secretkey", "secretkeys", "secretmaterial", "secretbytes",
  "kemsecretkey", "mnemonic", "mnemonics", "passphrase", "password",
  "recoveryphrase", "recoveryphrases", "seed", "seedphrase",
  "secret", "symmetrickey", "symmetrickeys", "derivedsecret",
]);

function assertNoSecretMaterial(value: unknown, path = "document", seen = new WeakSet<object>()): void {
  if (value === null || typeof value !== "object") return;
  if (seen.has(value)) throw new MajikLicenseInputError(`${path} contains a circular structure`);
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      for (let index = 0; index < value.length; index += 1) {
        if (Object.hasOwn(value, index)) assertNoSecretMaterial(value[index], `${path}[${index}]`, seen);
      }
      return;
    }
    const record = assertPlainRecord(value, path);
    for (const key of Reflect.ownKeys(record)) {
      if (typeof key !== "string") throw new MajikLicenseInputError(`${path} must not contain symbol keys`);
      const normalized = key.replace(/[-_]/g, "").toLowerCase();
      if (SECRET_FIELD_NAMES.has(normalized)) {
        throw new MajikLicenseInputError("License documents must never contain private keys, recovery material, or secrets", {
          context: { path: `${path}.${key}`.slice(0, 256) },
        });
      }
      const descriptor = Object.getOwnPropertyDescriptor(record, key);
      if (!descriptor || !descriptor.enumerable || !("value" in descriptor) || descriptor.get || descriptor.set) {
        throw new MajikLicenseInputError(`${path} must contain enumerable data properties only`);
      }
      assertNoSecretMaterial(descriptor.value, `${path}.${key}`, seen);
    }
  } finally {
    seen.delete(value);
  }
}

function validateFinalizationAttestation(value: unknown): FinalizationAttestationV1 {
  const attestation = assertPlainRecord(value, "proofs.finalizationAttestation");
  assertExactKeys(attestation, ["statement", "issuerSignature"], "proofs.finalizationAttestation");
  const statement = assertPlainRecord(attestation.statement, "finalization.statement");
  assertExactKeys(statement, [
    "protocolVersion", "payloadSchemaVersion", "containerVersion", "licenseId",
    "issuerId", "payloadDigest", "sealedEnvelopeDigest", "sealHash",
    "sealTimestamp", "sealedBy", "requiredAlgorithms", "finalizedAt",
  ], "finalization.statement");
  if (statement.protocolVersion !== 1 || statement.payloadSchemaVersion !== 1 || statement.containerVersion !== 1) {
    throw new MajikLicenseInputError("Unsupported finalization statement version");
  }
  for (const field of ["licenseId", "issuerId", "sealedBy"] as const) {
    assertString(statement[field], `finalization.statement.${field}`, 256);
  }
  for (const field of ["payloadDigest", "sealedEnvelopeDigest", "sealHash"] as const) {
    const digest = assertPlainRecord(statement[field], `finalization.statement.${field}`);
    assertExactKeys(digest, ["algorithm", "value"], `finalization.statement.${field}`);
    assertString(digest.algorithm, "digest.algorithm", 128);
    assertString(digest.value, "digest.value", 512);
  }
  for (const field of ["sealTimestamp", "finalizedAt"] as const) {
    if (typeof statement[field] !== "string" || !Number.isFinite(Date.parse(statement[field] as string))) {
      throw new MajikLicenseInputError(`Invalid finalization timestamp: ${field}`);
    }
  }
  if (!Array.isArray(statement.requiredAlgorithms) || statement.requiredAlgorithms.length === 0 ||
      statement.requiredAlgorithms.some((id) => typeof id !== "string" || id.length === 0) ||
      new Set(statement.requiredAlgorithms).size !== statement.requiredAlgorithms.length) {
    throw new MajikLicenseInputError("Finalization requiredAlgorithms must be a non-empty unique string array");
  }
  const issuerSignature = assertPlainRecord(attestation.issuerSignature, "finalization.issuerSignature");
  if (Object.keys(issuerSignature).length === 0) {
    throw new MajikLicenseInputError("Finalization issuer signature must not be empty");
  }
  return attestation as unknown as FinalizationAttestationV1;
}

/** Structural V1 document validation only; does not establish issuer trust or signature validity. */
export function validateLicenseDocumentV1(input: unknown, overrides: Partial<LicenseLimits> = {}): MjklicDocumentV1 {
  const limits = resolveLicenseLimits(overrides);
  assertNoSecretMaterial(input);
  const document = assertPlainRecord(input, "document");
  assertExactKeys(document, ["format", "protocolVersion", "containerVersion", "payload", "proofs"], "document");
  if (document.format !== "MJKLIC") throw new MajikLicenseInputError("Document format must be MJKLIC");
  if (document.protocolVersion !== 1) throw new MajikLicenseInputError("Unsupported MJKLIC protocol version");
  if (document.containerVersion !== 1) throw new MajikLicenseInputError("Unsupported MJKLIC container version");

  const payload = validateLicensePayloadV1(document.payload, limits);
  const proofs = assertPlainRecord(document.proofs, "proofs");
  assertExactKeys(proofs, ["signatureEnvelope", "finalizationAttestation"], "proofs");
  const envelope = assertPlainRecord(proofs.signatureEnvelope, "proofs.signatureEnvelope");
  assertExactKeys(envelope, Object.keys(envelope), "proofs.signatureEnvelope");
  if (envelope.version !== 2) throw new MajikLicenseInputError("MJKLIC V1 requires a Majik Signature V2 envelope");

  if (proofs.finalizationAttestation !== undefined) {
    const attestation = validateFinalizationAttestation(proofs.finalizationAttestation);
    if (attestation.statement.licenseId !== payload.licenseId ||
        attestation.statement.issuerId !== payload.issuer.issuerId) {
      throw new MajikLicenseInputError("Finalization attestation does not match the license payload");
    }
  }

  return cloneAndFreezeJson({
    format: "MJKLIC",
    protocolVersion: 1,
    containerVersion: 1,
    payload,
    proofs,
  }, limits.maxNestingDepth, "document", new WeakSet<object>(), 0, limits.maxMetadataStringBytes) as unknown as MjklicDocumentV1;
}
