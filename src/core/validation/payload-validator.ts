import {
  MajikLicenseInputError,
  MajikLicensePolicyError,
  MajikLicenseSchemaError,
  MajikLicenseUnsupportedVersionError,
  MajikLicenseValidityError,
} from "../errors/index.js";
import { resolveLicenseLimits, type LicenseLimits } from "../limits.js";
import {
  assertDenseArray,
  assertExactKeys,
  assertNoUndefinedFields,
  assertPlainRecord,
  requireCanonicalTimestamp,
  requireString,
  cloneAndFreezeJson,
  isJsonObjectValue,
} from "./guards.js";
import type { LicensePayloadV1 } from "../types/payload.js";
import type { EntitlementGrant } from "../types/entitlement.js";
import type { LicenseSubject, SubjectIdentityDescriptor } from "../types/subject.js";
import type { PublicKeyDescriptor, SubjectKeyBinding } from "../types/key.js";
import type { IssuerDescriptor } from "../types/issuer.js";
import type { LicenseConstraint } from "../types/constraints.js";
import type { LicenseValidity } from "../types/validity.js";
import type { RecipientAcceptancePolicy, SubjectProofPolicy } from "../types/acceptance.js";
import type { LicenseActivationPolicyV1 } from "../types/activation.js";
import type { DeviceBindingPolicy } from "../types/device.js";
import type { LicenseRelationship, RevocationReference } from "../types/revocation.js";
import type { LicenseExtension } from "../types/extensions.js";
import type { JsonObject } from "../types/common.js";

function requireString(value: unknown, field: string, maximumLength: number): string {
  assertString(value, field, maximumLength);
  return value;
}

function requireCanonicalTimestamp(value: unknown, field: string): string {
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

function jsonObjectValue(
  value: unknown,
  field: string,
  maximumDepth: number,
  maximumStringBytes: number,
): JsonObject {
  const source = assertPlainRecord(value, field);
  const cloned = cloneAndFreezeJson(
    source,
    maximumDepth,
    field,
    new WeakSet<object>(),
    0,
    maximumStringBytes,
  );
  if (!isJsonObjectValue(cloned)) {
    throw new MajikLicenseInputError(`${field} must be a JSON object`);
  }
  return cloned;
}

function stringArray(value: unknown, field: string, maximumLength: number, maximumItems: number, minimumItems = 0): readonly string[] {
  assertDenseArray<unknown>(value, field, maximumItems, minimumItems);
  const result = value.map((item, index) => requireString(item, `${field}[${index}]`, maximumLength));
  return Object.freeze(result);
}

function uniqueStrings(values: readonly string[], field: string): void {
  if (new Set(values).size !== values.length) {
    throw new MajikLicenseInputError(`${field} values must be unique`, { context: { field } });
  }
}

type ExpectedEntitlementScope =
  | { readonly kind: "license" }
  | { readonly kind: "subject"; readonly subjectId: string };

function validateEntitlement(
  value: unknown,
  field: string,
  expectedScope: ExpectedEntitlementScope,
): EntitlementGrant {
  const item = assertPlainRecord(value, field);
  assertExactKeys(item, ["name", "scope", "value", "quantity", "unit"], field);
  assertNoUndefinedFields(item, field);
  const name = requireString(item.name, `${field}.name`, 256);

  const scopeRecord = assertPlainRecord(item.scope, `${field}.scope`);
  if (expectedScope.kind === "license") {
    assertExactKeys(scopeRecord, ["kind"], `${field}.scope`);
    assertNoUndefinedFields(scopeRecord, `${field}.scope`);
    if (scopeRecord.kind !== "license") {
      throw new MajikLicenseInputError(`${field} must be license-scoped`);
    }
  } else {
    assertExactKeys(scopeRecord, ["kind", "subjectId"], `${field}.scope`);
    assertNoUndefinedFields(scopeRecord, `${field}.scope`);
    if (scopeRecord.kind !== "subject" || scopeRecord.subjectId !== expectedScope.subjectId) {
      throw new MajikLicenseInputError(`${field} must be scoped to its containing subject`);
    }
  }
  const scope: EntitlementGrant["scope"] = expectedScope.kind === "license"
    ? Object.freeze({ kind: "license" })
    : Object.freeze({ kind: "subject", subjectId: expectedScope.subjectId });

  const quantityValue = item.quantity;
  if (
    quantityValue !== undefined &&
    (typeof quantityValue !== "number" || !Number.isSafeInteger(quantityValue) || quantityValue < 0)
  ) {
    throw new MajikLicenseInputError(`${field}.quantity must be a non-negative safe integer`);
  }
  const unit = item.unit === undefined ? undefined : requireString(item.unit, `${field}.unit`, 64);
  const grantValue = item.value === undefined
    ? undefined
    : cloneAndFreezeJson(item.value, 8, `${field}.value`);

  return Object.freeze({
    name,
    scope,
    ...(grantValue !== undefined ? { value: grantValue } : {}),
    ...(quantityValue !== undefined ? { quantity: quantityValue } : {}),
    ...(unit !== undefined ? { unit } : {}),
  });
}

function validatePublicKeyDescriptor(value: unknown, field: string): PublicKeyDescriptor {
  const descriptor = assertPlainRecord(value, field);
  assertExactKeys(descriptor, ["keyId", "algorithmId", "encoding", "publicKey"], field);
  assertNoUndefinedFields(descriptor, field);
  const keyId = requireString(descriptor.keyId, `${field}.keyId`, 128);
  const algorithmId = requireString(descriptor.algorithmId, `${field}.algorithmId`, 128);
  if (descriptor.encoding !== "base64url") {
    throw new MajikLicenseInputError("Public key encoding must be base64url");
  }
  const publicKey = requireString(descriptor.publicKey, `${field}.publicKey`, 16_384);
  if (!/^[A-Za-z0-9_-]+$/.test(publicKey) || publicKey.length % 4 === 1) {
    throw new MajikLicenseInputError("Public key value must use canonical unpadded base64url encoding");
  }
  return Object.freeze({ keyId, algorithmId, encoding: "base64url", publicKey });
}

function validateKeyBinding(value: unknown, field: string): SubjectKeyBinding {
  const item = assertPlainRecord(value, field);
  assertExactKeys(item, ["fingerprint", "keys", "enrolledAt", "enrollmentProofId"], field);
  assertNoUndefinedFields(item, field);
  const fingerprint = requireString(item.fingerprint, `${field}.fingerprint`, 256);
  assertDenseArray<unknown>(item.keys, `${field}.keys`, 16, 1);
  const keys = item.keys.map((key, index) =>
    validatePublicKeyDescriptor(key, `${field}.keys[${index}]`),
  );
  uniqueStrings(keys.map((key) => key.keyId), `${field}.keys.keyId`);
  uniqueStrings(keys.map((key) => key.algorithmId), `${field}.keys.algorithmId`);

  const enrolledAt = item.enrolledAt === undefined
    ? undefined
    : requireCanonicalTimestamp(item.enrolledAt, `${field}.enrolledAt`);
  const enrollmentProofId = item.enrollmentProofId === undefined
    ? undefined
    : requireString(item.enrollmentProofId, `${field}.enrollmentProofId`, 256);

  return Object.freeze({
    fingerprint,
    keys: Object.freeze(keys),
    ...(enrolledAt !== undefined ? { enrolledAt } : {}),
    ...(enrollmentProofId !== undefined ? { enrollmentProofId } : {}),
  });
}

function validateSubject(value: unknown, index: number, limits: LicenseLimits): LicenseSubject {
  const field = `subjects[${index}]`;
  const subject = assertPlainRecord(value, field);
  assertExactKeys(subject, [
    "subjectId",
    "identity",
    "keyBindings",
    "acceptanceKeyBindingFingerprint",
    "entitlements",
    "metadata",
  ], field);
  assertNoUndefinedFields(subject, field);
  const subjectId = requireString(subject.subjectId, `${field}.subjectId`, 256);

  let identity: SubjectIdentityDescriptor | undefined;
  if (subject.identity !== undefined) {
    const identityRecord = assertPlainRecord(subject.identity, `${field}.identity`);
    assertExactKeys(identityRecord, ["type", "value"], `${field}.identity`);
    assertNoUndefinedFields(identityRecord, `${field}.identity`);
    identity = Object.freeze({
      type: requireString(identityRecord.type, `${field}.identity.type`, 128),
      value: requireString(identityRecord.value, `${field}.identity.value`, 512),
    });
  }

  let keyBindings: readonly SubjectKeyBinding[] | undefined;
  if (subject.keyBindings !== undefined) {
    assertDenseArray<unknown>(subject.keyBindings, `${field}.keyBindings`, 32);
    keyBindings = Object.freeze(subject.keyBindings.map((binding, bindingIndex) =>
      validateKeyBinding(binding, `${field}.keyBindings[${bindingIndex}]`),
    ));
    uniqueStrings(keyBindings.map((binding) => binding.fingerprint), `${field}.keyBindings.fingerprint`);
  }

  const acceptanceKeyBindingFingerprint = subject.acceptanceKeyBindingFingerprint === undefined
    ? undefined
    : requireString(subject.acceptanceKeyBindingFingerprint, `${field}.acceptanceKeyBindingFingerprint`, 256);

  let entitlements: readonly EntitlementGrant[] | undefined;
  if (subject.entitlements !== undefined) {
    assertDenseArray<unknown>(
      subject.entitlements,
      `${field}.entitlements`,
      limits.maxEntitlementsPerCollection,
    );
    const grants = subject.entitlements.map((grant, grantIndex) =>
      validateEntitlement(
        grant,
        `${field}.entitlements[${grantIndex}]`,
        { kind: "subject", subjectId },
      ),
    );
    uniqueStrings(grants.map((grant) => grant.name), `${field}.entitlements.name`);
    entitlements = Object.freeze(grants);
  }

  const metadata = subject.metadata === undefined
    ? undefined
    : jsonObjectValue(
      subject.metadata,
      `${field}.metadata`,
      limits.maxNestingDepth,
      limits.maxMetadataStringBytes,
    );

  return Object.freeze({
    subjectId,
    ...(identity !== undefined ? { identity } : {}),
    ...(keyBindings !== undefined ? { keyBindings } : {}),
    ...(acceptanceKeyBindingFingerprint !== undefined ? { acceptanceKeyBindingFingerprint } : {}),
    ...(entitlements !== undefined ? { entitlements } : {}),
    ...(metadata !== undefined ? { metadata } : {}),
  });
}

function validateIssuer(value: unknown): IssuerDescriptor {
  const issuer = assertPlainRecord(value, "issuer");
  assertExactKeys(issuer, ["issuerId", "keyId", "signerId", "displayName"], "issuer");
  assertNoUndefinedFields(issuer, "issuer");
  return Object.freeze({
    issuerId: requireString(issuer.issuerId, "issuer.issuerId", 256),
    keyId: requireString(issuer.keyId, "issuer.keyId", 128),
    signerId: requireString(issuer.signerId, "issuer.signerId", 256),
    ...(issuer.displayName !== undefined
      ? { displayName: requireString(issuer.displayName, "issuer.displayName", 256) }
      : {}),
  });
}

function validateAcceptancePolicy(value: unknown, subjectCount: number): RecipientAcceptancePolicy {
  const policy = assertPlainRecord(value, "acceptancePolicy");
  if (policy.mode === "none") {
    assertExactKeys(policy, ["mode"], "acceptancePolicy");
    assertNoUndefinedFields(policy, "acceptancePolicy");
    return Object.freeze({ mode: "none" });
  }
  if (policy.mode === "all") {
    assertExactKeys(policy, ["mode"], "acceptancePolicy");
    assertNoUndefinedFields(policy, "acceptancePolicy");
    return Object.freeze({ mode: "all" });
  }
  if (policy.mode === "threshold") {
    assertExactKeys(policy, ["mode", "threshold"], "acceptancePolicy");
    assertNoUndefinedFields(policy, "acceptancePolicy");
    const threshold = policy.threshold;
    if (
      typeof threshold !== "number" ||
      !Number.isSafeInteger(threshold) ||
      threshold < 1 ||
      threshold > subjectCount
    ) {
      throw new MajikLicensePolicyError("Acceptance threshold must be between one and the number of subjects");
    }
    return Object.freeze({ mode: "threshold", threshold });
  }
  throw new MajikLicenseInputError("Unsupported recipient acceptance policy");
}

function validateActivationPolicy(value: unknown): LicenseActivationPolicyV1 {
  const policy = assertPlainRecord(value, "activationPolicy");
  if (policy.mode === "none") {
    assertExactKeys(policy, ["mode"], "activationPolicy");
    assertNoUndefinedFields(policy, "activationPolicy");
    return Object.freeze({ mode: "none" });
  }
  if (policy.mode === "required") {
    assertExactKeys(policy, ["mode"], "activationPolicy");
    assertNoUndefinedFields(policy, "activationPolicy");
    return Object.freeze({ mode: "required" });
  }
  throw new MajikLicenseInputError("Unsupported license activation policy");
}

function validateProofPolicy(value: unknown): SubjectProofPolicy | undefined {
  if (value === undefined) return undefined;
  const policy = assertPlainRecord(value, "subjectProofPolicy");
  if (policy.mode === "none") {
    assertExactKeys(policy, ["mode"], "subjectProofPolicy");
    assertNoUndefinedFields(policy, "subjectProofPolicy");
    return Object.freeze({ mode: "none" });
  }
  if (policy.mode === "enrollment") {
    assertExactKeys(policy, ["mode"], "subjectProofPolicy");
    assertNoUndefinedFields(policy, "subjectProofPolicy");
    return Object.freeze({ mode: "enrollment" });
  }
  if (policy.mode === "session") {
    assertExactKeys(policy, ["mode", "maxAgeSeconds"], "subjectProofPolicy");
    assertNoUndefinedFields(policy, "subjectProofPolicy");
    const maxAgeSeconds = policy.maxAgeSeconds;
    if (typeof maxAgeSeconds !== "number" || !Number.isSafeInteger(maxAgeSeconds) || maxAgeSeconds <= 0) {
      throw new MajikLicenseInputError("subjectProofPolicy.maxAgeSeconds must be a positive safe integer");
    }
    return Object.freeze({ mode: "session", maxAgeSeconds });
  }
  throw new MajikLicenseInputError("Unsupported subject proof policy");
}

function validateValidity(value: unknown): LicenseValidity {
  const validity = assertPlainRecord(value, "validity");
  assertExactKeys(validity, ["issuedAt", "notBefore", "expiresAt"], "validity");
  assertNoUndefinedFields(validity, "validity");
  const issuedAt = requireCanonicalTimestamp(validity.issuedAt, "validity.issuedAt");
  const notBefore = validity.notBefore === undefined
    ? undefined
    : requireCanonicalTimestamp(validity.notBefore, "validity.notBefore");
  const expiresAt = validity.expiresAt === undefined
    ? undefined
    : requireCanonicalTimestamp(validity.expiresAt, "validity.expiresAt");
  const start = Date.parse(notBefore ?? issuedAt);
  const end = expiresAt === undefined ? undefined : Date.parse(expiresAt);
  if (end !== undefined && end <= start) {
    throw new MajikLicenseValidityError("validity.expiresAt must be later than notBefore or issuedAt");
  }
  return Object.freeze({
    issuedAt,
    ...(notBefore !== undefined ? { notBefore } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  });
}

function validateRelationships(value: unknown, licenseId: string): readonly LicenseRelationship[] | undefined {
  if (value === undefined) return undefined;
  assertDenseArray<unknown>(value, "relationships", 32, 1);
  const relationships = value.map((item, index): LicenseRelationship => {
    const field = `relationships[${index}]`;
    const relationship = assertPlainRecord(item, field);
    if (relationship.kind !== "supersedes" && relationship.kind !== "revokes") {
      throw new MajikLicenseInputError("Unsupported license relationship kind");
    }
    assertExactKeys(relationship, ["kind", "licenseId", "reason"], field);
    assertNoUndefinedFields(relationship, field);
    const relatedLicenseId = requireString(relationship.licenseId, `${field}.licenseId`, 256);
    if (relatedLicenseId === licenseId) {
      throw new MajikLicensePolicyError("A license cannot supersede or revoke itself");
    }
    const reason = relationship.reason === undefined
      ? undefined
      : requireString(relationship.reason, `${field}.reason`, 1_024);
    if (relationship.kind === "supersedes") {
      return Object.freeze({
        kind: "supersedes",
        licenseId: relatedLicenseId,
        ...(reason !== undefined ? { reason } : {}),
      });
    }
    return Object.freeze({
      kind: "revokes",
      licenseId: relatedLicenseId,
      ...(reason !== undefined ? { reason } : {}),
    });
  });
  uniqueStrings(relationships.map((item) => item.licenseId), "relationships.licenseId");
  return Object.freeze(relationships);
}

function validateConstraints(
  value: unknown,
  subjects: readonly LicenseSubject[],
  limits: LicenseLimits,
): readonly LicenseConstraint[] | undefined {
  if (value === undefined) return undefined;
  assertDenseArray<unknown>(value, "constraints", 256);
  const constraints = value.map((item, index): LicenseConstraint => {
    const field = `constraints[${index}]`;
    const constraint = assertPlainRecord(item, field);
    if (constraint.type === "max-devices") {
      assertExactKeys(constraint, ["type", "maximum", "subjectId"], field);
      assertNoUndefinedFields(constraint, field);
      const maximum = constraint.maximum;
      if (typeof maximum !== "number" || !Number.isSafeInteger(maximum) || maximum < 1) {
        throw new MajikLicenseInputError("max-devices.maximum must be a positive integer");
      }
      const subjectId = constraint.subjectId === undefined
        ? undefined
        : requireString(constraint.subjectId, "constraint.subjectId", 256);
      if (subjectId !== undefined && !subjects.some((subject) => subject.subjectId === subjectId)) {
        throw new MajikLicensePolicyError("max-devices constraint references an unknown subject");
      }
      return Object.freeze({
        type: "max-devices",
        maximum,
        ...(subjectId !== undefined ? { subjectId } : {}),
      });
    }
    if (constraint.type === "minimum-version") {
      assertExactKeys(constraint, ["type", "version"], field);
      assertNoUndefinedFields(constraint, field);
      return Object.freeze({
        type: "minimum-version",
        version: requireString(constraint.version, "constraint.version", 128),
      });
    }
    if (constraint.type === "maximum-version") {
      assertExactKeys(constraint, ["type", "version"], field);
      assertNoUndefinedFields(constraint, field);
      return Object.freeze({
        type: "maximum-version",
        version: requireString(constraint.version, "constraint.version", 128),
      });
    }
    if (constraint.type === "region-allowlist") {
      assertExactKeys(constraint, ["type", "regions"], field);
      assertNoUndefinedFields(constraint, field);
      const regions = stringArray(constraint.regions, "constraint.regions", 64, 256, 1);
      uniqueStrings(regions, "constraint.regions");
      return Object.freeze({ type: "region-allowlist", regions });
    }
    if (constraint.type === "custom") {
      assertExactKeys(constraint, ["type", "namespace", "value"], field);
      assertNoUndefinedFields(constraint, field);
      const namespace = requireString(constraint.namespace, "constraint.namespace", 256);
      const customValue = cloneAndFreezeJson(
        constraint.value,
        limits.maxNestingDepth,
        "constraint.value",
        new WeakSet<object>(),
        0,
        limits.maxMetadataStringBytes,
      );
      return Object.freeze({ type: "custom", namespace, value: customValue });
    }
    throw new MajikLicenseInputError("Unsupported constraint type");
  });
  return Object.freeze(constraints);
}

function validateDeviceBindingPolicy(value: unknown): DeviceBindingPolicy | undefined {
  if (value === undefined) return undefined;
  const policy = assertPlainRecord(value, "deviceBindingPolicy");
  if (policy.mode === "none") {
    assertExactKeys(policy, ["mode"], "deviceBindingPolicy");
    assertNoUndefinedFields(policy, "deviceBindingPolicy");
    return Object.freeze({ mode: "none" });
  }
  if (policy.mode === "registered-key") {
    assertExactKeys(policy, ["mode", "required", "allowedFingerprints"], "deviceBindingPolicy");
    assertNoUndefinedFields(policy, "deviceBindingPolicy");
    if (policy.required !== true) {
      throw new MajikLicenseInputError("registered-key device policy must be required");
    }
    let allowedFingerprints: readonly string[] | undefined;
    if (policy.allowedFingerprints !== undefined) {
      allowedFingerprints = stringArray(
        policy.allowedFingerprints,
        "deviceBindingPolicy.allowedFingerprints",
        256,
        256,
      );
      uniqueStrings(allowedFingerprints, "deviceBindingPolicy.allowedFingerprints");
    }
    return Object.freeze({
      mode: "registered-key",
      required: true,
      ...(allowedFingerprints !== undefined ? { allowedFingerprints } : {}),
    });
  }
  throw new MajikLicenseInputError("Unsupported device binding policy");
}

function validateRevocation(value: unknown): RevocationReference | undefined {
  if (value === undefined) return undefined;
  const revocation = assertPlainRecord(value, "revocation");
  assertExactKeys(revocation, ["revocationId", "statusUrl"], "revocation");
  assertNoUndefinedFields(revocation, "revocation");
  const revocationId = requireString(revocation.revocationId, "revocation.revocationId", 256);
  let statusUrl: string | undefined;
  if (revocation.statusUrl !== undefined) {
    statusUrl = requireString(revocation.statusUrl, "revocation.statusUrl", 2_048);
    let url: URL;
    try {
      url = new URL(statusUrl);
    } catch {
      throw new MajikLicenseInputError("revocation.statusUrl must be an absolute URL");
    }
    if (url.protocol !== "https:") {
      throw new MajikLicenseInputError("revocation.statusUrl must use HTTPS");
    }
  }
  return Object.freeze({
    revocationId,
    ...(statusUrl !== undefined ? { statusUrl } : {}),
  });
}

function validateExtensions(value: unknown, limits: LicenseLimits): readonly LicenseExtension[] | undefined {
  if (value === undefined) return undefined;
  assertDenseArray<unknown>(value, "extensions", limits.maxExtensions);
  const namespaces: string[] = [];
  const extensions = value.map((extension, index) => {
    const field = `extensions[${index}]`;
    const item = assertPlainRecord(extension, field);
    assertExactKeys(item, ["namespace", "critical", "value"], field);
    assertNoUndefinedFields(item, field);
    const namespace = requireString(item.namespace, "extension.namespace", 256);
    if (typeof item.critical !== "boolean") {
      throw new MajikLicenseInputError("extension.critical must be boolean");
    }
    const extensionValue = cloneAndFreezeJson(
      item.value,
      limits.maxNestingDepth,
      "extension.value",
      new WeakSet<object>(),
      0,
      limits.maxMetadataStringBytes,
    );
    namespaces.push(namespace);
    return Object.freeze({ namespace, critical: item.critical, value: extensionValue });
  });
  uniqueStrings(namespaces, "extensions.namespace");
  return Object.freeze(extensions);
}

/** Phase 1 semantic validation. Wire decoding and cryptographic verification are separate boundaries. */
export function validateLicensePayloadV1(
  input: unknown,
  overrides: Partial<LicenseLimits> = {},
): LicensePayloadV1 {
  const limits = resolveLicenseLimits(overrides);
  const payload = assertPlainRecord(input, "payload");
  assertExactKeys(payload, [
    "schema",
    "schemaVersion",
    "licenseId",
    "issuer",
    "audience",
    "subjects",
    "entitlements",
    "constraints",
    "validity",
    "acceptancePolicy",
    "activationPolicy",
    "subjectProofPolicy",
    "deviceBindingPolicy",
    "revocation",
    "relationships",
    "extensions",
  ], "payload");
  assertNoUndefinedFields(payload, "payload");

  if (payload.schema !== "MJKLIC-PAYLOAD") {
    throw new MajikLicenseSchemaError("Payload schema identifier must be MJKLIC-PAYLOAD");
  }
  if (payload.schemaVersion !== 1) {
    throw new MajikLicenseUnsupportedVersionError("Unsupported payload schema version");
  }
  const licenseId = requireString(payload.licenseId, "licenseId", 256);
  const issuer = validateIssuer(payload.issuer);
  const audience = stringArray(payload.audience, "audience", 256, 128, 1);
  uniqueStrings(audience, "audience");

  assertDenseArray<unknown>(payload.subjects, "subjects", limits.maxSubjects, 1);
  const subjects = Object.freeze(payload.subjects.map((subject, index) =>
    validateSubject(subject, index, limits),
  ));
  uniqueStrings(subjects.map((subject) => subject.subjectId), "subjects.subjectId");

  assertDenseArray<unknown>(
    payload.entitlements,
    "entitlements",
    limits.maxEntitlementsPerCollection,
  );
  const entitlements = Object.freeze(payload.entitlements.map((grant, index) =>
    validateEntitlement(grant, `entitlements[${index}]`, { kind: "license" }),
  ));
  const licenseEntitlementNames = entitlements.map((grant) => grant.name);
  uniqueStrings(licenseEntitlementNames, "entitlements.name");

  for (const subject of subjects) {
    const subjectNames = subject.entitlements?.map((grant) => grant.name) ?? [];
    const overlaps = subjectNames.filter((name) => licenseEntitlementNames.includes(name));
    if (overlaps.length > 0) {
      throw new MajikLicensePolicyError("License-scoped and subject-scoped entitlements cannot share a name", {
        context: { subjectId: subject.subjectId, entitlement: overlaps[0] },
      });
    }
  }

  const constraints = validateConstraints(payload.constraints, subjects, limits);
  const validity = validateValidity(payload.validity);
  const acceptancePolicy = validateAcceptancePolicy(payload.acceptancePolicy, subjects.length);
  const activationPolicy = validateActivationPolicy(payload.activationPolicy);
  const subjectProofPolicy = validateProofPolicy(payload.subjectProofPolicy);
  if (subjectProofPolicy?.mode === "enrollment" || subjectProofPolicy?.mode === "session") {
    const ambiguousBinding = subjects.find((subject) => subject.keyBindings?.length !== 1);
    if (ambiguousBinding) {
      throw new MajikLicensePolicyError(
        "Enrollment/session proof policy requires exactly one embedded public-key binding per subject",
        { context: { subjectId: ambiguousBinding.subjectId } },
      );
    }
  }

  const relationships = validateRelationships(payload.relationships, licenseId);
  if (acceptancePolicy.mode !== "none") {
    const fingerprints: string[] = [];
    for (const subject of subjects) {
      const fingerprint = subject.acceptanceKeyBindingFingerprint;
      if (!fingerprint) {
        throw new MajikLicensePolicyError("Every acceptance-enabled subject must designate an acceptance key binding");
      }
      if (!subject.keyBindings?.some((binding) => binding.fingerprint === fingerprint)) {
        throw new MajikLicensePolicyError("Acceptance key fingerprint must match an enrolled subject key binding", {
          context: { subjectId: subject.subjectId },
        });
      }
      fingerprints.push(fingerprint);
    }
    uniqueStrings(fingerprints, "acceptanceKeyBindingFingerprint");
  }

  const deviceBindingPolicy = validateDeviceBindingPolicy(payload.deviceBindingPolicy);
  const revocation = validateRevocation(payload.revocation);
  const extensions = validateExtensions(payload.extensions, limits);

  return Object.freeze({
    schema: "MJKLIC-PAYLOAD",
    schemaVersion: 1,
    licenseId,
    issuer,
    audience,
    subjects,
    entitlements,
    ...(constraints !== undefined ? { constraints } : {}),
    validity,
    acceptancePolicy,
    activationPolicy,
    ...(subjectProofPolicy !== undefined ? { subjectProofPolicy } : {}),
    ...(deviceBindingPolicy !== undefined ? { deviceBindingPolicy } : {}),
    ...(revocation !== undefined ? { revocation } : {}),
    ...(relationships !== undefined ? { relationships } : {}),
    ...(extensions !== undefined ? { extensions } : {}),
  });
}
