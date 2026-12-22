import { MajikLicenseInputError, MajikLicensePolicyError, MajikLicenseSchemaError, MajikLicenseUnsupportedVersionError, MajikLicenseValidityError } from "../errors/index.js";
import { resolveLicenseLimits, type LicenseLimits } from "../limits.js";
import { assertCanonicalTimestamp, assertDenseArray, assertExactKeys, assertPlainRecord, assertString, cloneAndFreezeJson } from "./guards.js";
import type { LicensePayloadV1 } from "../types/payload.js";
import type { EntitlementGrant } from "../types/entitlement.js";
import type { LicenseSubject } from "../types/subject.js";

function uniqueStrings(values: readonly string[], field: string): void {
  if (new Set(values).size !== values.length) {
    throw new MajikLicenseInputError(`${field} values must be unique`, { context: { field } });
  }
}

type ExpectedEntitlementScope =
  | { readonly kind: "license" }
  | { readonly kind: "subject"; readonly subjectId: string };

function validateEntitlement(value: unknown, field: string, expectedScope: ExpectedEntitlementScope): EntitlementGrant {
  const item = assertPlainRecord(value, field);
  assertExactKeys(item, ["name", "scope", "value", "quantity", "unit"], field);
  assertString(item.name, `${field}.name`, 256);
  const scope = assertPlainRecord(item.scope, `${field}.scope`);
  if (expectedScope.kind === "license") {
    assertExactKeys(scope, ["kind"], `${field}.scope`);
    if (scope.kind !== "license") throw new MajikLicenseInputError(`${field} must be license-scoped`);
  } else {
    assertExactKeys(scope, ["kind", "subjectId"], `${field}.scope`);
    if (scope.kind !== "subject" || scope.subjectId !== expectedScope.subjectId) {
      throw new MajikLicenseInputError(`${field} must be scoped to its containing subject`);
    }
  }
  if (item.quantity !== undefined && (!Number.isSafeInteger(item.quantity) || (item.quantity as number) < 0)) {
    throw new MajikLicenseInputError(`${field}.quantity must be a non-negative safe integer`);
  }
  if (item.unit !== undefined) assertString(item.unit, `${field}.unit`, 64);
  if (item.value !== undefined) cloneAndFreezeJson(item.value, 8, `${field}.value`);
  return item as unknown as EntitlementGrant;
}

function validateSubject(value: unknown, index: number, limits: LicenseLimits): LicenseSubject {
  const field = `subjects[${index}]`;
  const subject = assertPlainRecord(value, field);
  assertExactKeys(subject, ["subjectId", "identity", "keyBindings", "acceptanceKeyBindingFingerprint", "entitlements", "metadata"], field);
  assertString(subject.subjectId, `${field}.subjectId`, 256);

  if (subject.identity !== undefined) {
    const identity = assertPlainRecord(subject.identity, `${field}.identity`);
    assertExactKeys(identity, ["type", "value"], `${field}.identity`);
    assertString(identity.type, `${field}.identity.type`, 128);
    assertString(identity.value, `${field}.identity.value`, 512);
  }

  if (subject.keyBindings !== undefined) {
    assertDenseArray(subject.keyBindings, `${field}.keyBindings`, 32);
    const fingerprints: string[] = [];
    subject.keyBindings.forEach((binding, bindingIndex) => {
      const item = assertPlainRecord(binding, `${field}.keyBindings[${bindingIndex}]`);
      assertExactKeys(item, ["fingerprint", "keys", "enrolledAt", "enrollmentProofId"], `${field}.keyBindings[${bindingIndex}]`);
      assertString(item.fingerprint, "keyBinding.fingerprint", 256);
      fingerprints.push(item.fingerprint);
      assertDenseArray(item.keys, "keyBinding.keys", 16, 1);
      const keyIds: string[] = [];
      const algorithms: string[] = [];
      item.keys.forEach((key, keyIndex) => {
        const descriptor = assertPlainRecord(key, `keyBinding.keys[${keyIndex}]`);
        assertExactKeys(descriptor, ["keyId", "algorithmId", "encoding", "publicKey"], "keyBinding.key");
        assertString(descriptor.keyId, "keyBinding.key.keyId", 128);
        assertString(descriptor.algorithmId, "keyBinding.key.algorithmId", 128);
        if (descriptor.encoding !== "base64url") throw new MajikLicenseInputError("Public key encoding must be base64url");
        assertString(descriptor.publicKey, "keyBinding.key.publicKey", 16_384);
        if (!/^[A-Za-z0-9_-]+$/.test(descriptor.publicKey) || descriptor.publicKey.length % 4 === 1) {
          throw new MajikLicenseInputError("Public key value must use canonical unpadded base64url encoding");
        }
        keyIds.push(descriptor.keyId);
        algorithms.push(descriptor.algorithmId);
      });
      uniqueStrings(keyIds, "keyBinding.keys.keyId");
      uniqueStrings(algorithms, "keyBinding.keys.algorithmId");
      if (item.enrolledAt !== undefined) assertCanonicalTimestamp(item.enrolledAt, "keyBinding.enrolledAt");
      if (item.enrollmentProofId !== undefined) assertString(item.enrollmentProofId, "keyBinding.enrollmentProofId", 256);
    });
    uniqueStrings(fingerprints, `${field}.keyBindings.fingerprint`);
  }

  if (subject.acceptanceKeyBindingFingerprint !== undefined) {
    assertString(subject.acceptanceKeyBindingFingerprint, `${field}.acceptanceKeyBindingFingerprint`, 256);
  }

  if (subject.entitlements !== undefined) {
    assertDenseArray(subject.entitlements, `${field}.entitlements`, limits.maxEntitlementsPerCollection);
    const names: string[] = [];
    subject.entitlements.forEach((grant, grantIndex) => {
      const validated = validateEntitlement(grant, `${field}.entitlements[${grantIndex}]`, { kind: "subject", subjectId: String(subject.subjectId) });
      names.push(validated.name);
    });
    uniqueStrings(names, `${field}.entitlements.name`);
  }

  if (subject.metadata !== undefined) {
    cloneAndFreezeJson(subject.metadata, limits.maxNestingDepth, `${field}.metadata`, new WeakSet<object>(), 0, limits.maxMetadataStringBytes);
  }
  return subject as unknown as LicenseSubject;
}

function validateAcceptancePolicy(value: unknown, subjectCount: number): LicensePayloadV1["acceptancePolicy"] {
  const policy = assertPlainRecord(value, "acceptancePolicy");
  if (policy.mode === "none" || policy.mode === "all") {
    assertExactKeys(policy, ["mode"], "acceptancePolicy");
    return policy as LicensePayloadV1["acceptancePolicy"];
  }
  if (policy.mode === "threshold") {
    assertExactKeys(policy, ["mode", "threshold"], "acceptancePolicy");
    if (!Number.isSafeInteger(policy.threshold) || (policy.threshold as number) < 1 || (policy.threshold as number) > subjectCount) {
      throw new MajikLicensePolicyError("Acceptance threshold must be between one and the number of subjects");
    }
    return policy as LicensePayloadV1["acceptancePolicy"];
  }
  throw new MajikLicenseInputError("Unsupported recipient acceptance policy");
}

function validateActivationPolicy(value: unknown): LicensePayloadV1["activationPolicy"] {
  const policy = assertPlainRecord(value, "activationPolicy");
  if (policy.mode === "none" || policy.mode === "required") {
    assertExactKeys(policy, ["mode"], "activationPolicy");
    return policy as LicensePayloadV1["activationPolicy"];
  }
  throw new MajikLicenseInputError("Unsupported license activation policy");
}

function validateValidity(value: unknown): void {
  const validity = assertPlainRecord(value, "validity");
  assertExactKeys(validity, ["issuedAt", "notBefore", "expiresAt"], "validity");
  assertCanonicalTimestamp(validity.issuedAt, "validity.issuedAt");
  if (validity.notBefore !== undefined) assertCanonicalTimestamp(validity.notBefore, "validity.notBefore");
  if (validity.expiresAt !== undefined) assertCanonicalTimestamp(validity.expiresAt, "validity.expiresAt");
  const start = Date.parse((validity.notBefore ?? validity.issuedAt) as string);
  const end = validity.expiresAt === undefined ? undefined : Date.parse(validity.expiresAt as string);
  if (end !== undefined && end <= start) {
    throw new MajikLicenseValidityError("validity.expiresAt must be later than notBefore or issuedAt");
  }
}

function validateProofPolicy(value: unknown): LicensePayloadV1["subjectProofPolicy"] {
  if (value === undefined) return undefined;
  const policy = assertPlainRecord(value, "subjectProofPolicy");
  if (policy.mode === "none" || policy.mode === "enrollment") {
    assertExactKeys(policy, ["mode"], "subjectProofPolicy");
    return policy as NonNullable<LicensePayloadV1["subjectProofPolicy"]>;
  }
  if (policy.mode === "session") {
    assertExactKeys(policy, ["mode", "maxAgeSeconds"], "subjectProofPolicy");
    if (!Number.isSafeInteger(policy.maxAgeSeconds) || (policy.maxAgeSeconds as number) <= 0) {
      throw new MajikLicenseInputError("subjectProofPolicy.maxAgeSeconds must be a positive safe integer");
    }
    return policy as NonNullable<LicensePayloadV1["subjectProofPolicy"]>;
  }
  throw new MajikLicenseInputError("Unsupported subject proof policy");
}

function validateRelationships(value: unknown, licenseId: string): void {
  if (value === undefined) return;
  assertDenseArray(value, "relationships", 32, 1);
  const relatedIds: string[] = [];
  value.forEach((item, index) => {
    const field = `relationships[${index}]`;
    const relationship = assertPlainRecord(item, field);
    if (relationship.kind === "supersedes" || relationship.kind === "revokes") {
      assertExactKeys(relationship, ["kind", "licenseId", "reason"], field);
    } else {
      throw new MajikLicenseInputError("Unsupported license relationship kind");
    }
    assertString(relationship.licenseId, `${field}.licenseId`, 256);
    if (relationship.licenseId === licenseId) {
      throw new MajikLicensePolicyError("A license cannot supersede or revoke itself");
    }
    if (relationship.reason !== undefined) assertString(relationship.reason, `${field}.reason`, 1_024);
    relatedIds.push(relationship.licenseId);
  });
  uniqueStrings(relatedIds, "relationships.licenseId");
}

/** Phase 1 semantic validation. Wire decoding and cryptographic verification are separate boundaries. */
export function validateLicensePayloadV1(input: unknown, overrides: Partial<LicenseLimits> = {}): LicensePayloadV1 {
  const limits = resolveLicenseLimits(overrides);
  const payload = assertPlainRecord(input, "payload");
  assertExactKeys(payload, ["schema", "schemaVersion", "licenseId", "issuer", "audience", "subjects", "entitlements", "constraints", "validity", "acceptancePolicy", "activationPolicy", "subjectProofPolicy", "deviceBindingPolicy", "revocation", "relationships", "extensions"], "payload");

  if (payload.schema !== "MJKLIC-PAYLOAD") throw new MajikLicenseSchemaError("Payload schema identifier must be MJKLIC-PAYLOAD");
  if (payload.schemaVersion !== 1) throw new MajikLicenseUnsupportedVersionError("Unsupported payload schema version");
  assertString(payload.licenseId, "licenseId", 256);

  const issuer = assertPlainRecord(payload.issuer, "issuer");
  assertExactKeys(issuer, ["issuerId", "keyId", "signerId", "displayName"], "issuer");
  assertString(issuer.issuerId, "issuer.issuerId", 256);
  assertString(issuer.keyId, "issuer.keyId", 128);
  assertString(issuer.signerId, "issuer.signerId", 256);
  if (issuer.displayName !== undefined) assertString(issuer.displayName, "issuer.displayName", 256);

  assertDenseArray(payload.audience, "audience", 128, 1);
  (payload.audience as unknown[]).forEach((audience, index) => assertString(audience, `audience[${index}]`, 256));
  uniqueStrings(payload.audience as string[], "audience");

  assertDenseArray(payload.subjects, "subjects", limits.maxSubjects, 1);
  const subjects = payload.subjects.map((subject, index) => validateSubject(subject, index, limits));
  uniqueStrings(subjects.map((subject) => subject.subjectId), "subjects.subjectId");

  assertDenseArray(payload.entitlements, "entitlements", limits.maxEntitlementsPerCollection);
  const licenseEntitlementNames: string[] = [];
  payload.entitlements.forEach((grant, index) => {
    licenseEntitlementNames.push(validateEntitlement(grant, `entitlements[${index}]`, { kind: "license" }).name);
  });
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

  if (payload.constraints !== undefined) {
    assertDenseArray(payload.constraints, "constraints", 256);
    payload.constraints.forEach((item, index) => {
      const constraint = assertPlainRecord(item, `constraints[${index}]`);
      if (constraint.type === "max-devices") {
        assertExactKeys(constraint, ["type", "maximum", "subjectId"], "constraint");
        if (!Number.isSafeInteger(constraint.maximum) || (constraint.maximum as number) < 1) throw new MajikLicenseInputError("max-devices.maximum must be a positive integer");
        if (constraint.subjectId !== undefined) {
          assertString(constraint.subjectId, "constraint.subjectId", 256);
          if (!subjects.some((subject) => subject.subjectId === constraint.subjectId)) {
            throw new MajikLicensePolicyError("max-devices constraint references an unknown subject");
          }
        }
      } else if (constraint.type === "minimum-version" || constraint.type === "maximum-version") {
        assertExactKeys(constraint, ["type", "version"], "constraint");
        assertString(constraint.version, "constraint.version", 128);
      } else if (constraint.type === "region-allowlist") {
        assertExactKeys(constraint, ["type", "regions"], "constraint");
        assertDenseArray(constraint.regions, "constraint.regions", 256, 1);
        constraint.regions.forEach((region, index) => assertString(region, `constraint.regions[${index}]`, 64));
        uniqueStrings(constraint.regions as string[], "constraint.regions");
      } else if (constraint.type === "custom") {
        assertExactKeys(constraint, ["type", "namespace", "value"], "constraint");
        assertString(constraint.namespace, "constraint.namespace", 256);
        cloneAndFreezeJson(constraint.value, limits.maxNestingDepth, "constraint.value", new WeakSet<object>(), 0, limits.maxMetadataStringBytes);
      } else {
        throw new MajikLicenseInputError("Unsupported constraint type");
      }
    });
  }

  validateValidity(payload.validity);
  const acceptancePolicy = validateAcceptancePolicy(payload.acceptancePolicy, subjects.length);
  validateActivationPolicy(payload.activationPolicy);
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
  validateRelationships(payload.relationships, payload.licenseId);

  if (acceptancePolicy.mode !== "none") {
    const fingerprints: string[] = [];
    for (const subject of subjects) {
      const fingerprint = subject.acceptanceKeyBindingFingerprint;
      if (!fingerprint) throw new MajikLicensePolicyError("Every acceptance-enabled subject must designate an acceptance key binding");
      if (!subject.keyBindings?.some((binding) => binding.fingerprint === fingerprint)) {
        throw new MajikLicensePolicyError("Acceptance key fingerprint must match an enrolled subject key binding", {
          context: { subjectId: subject.subjectId },
        });
      }
      fingerprints.push(fingerprint);
    }
    uniqueStrings(fingerprints, "acceptanceKeyBindingFingerprint");
  }

  if (payload.deviceBindingPolicy !== undefined) {
    const devicePolicy = assertPlainRecord(payload.deviceBindingPolicy, "deviceBindingPolicy");
    if (devicePolicy.mode === "none") assertExactKeys(devicePolicy, ["mode"], "deviceBindingPolicy");
    else if (devicePolicy.mode === "registered-key") {
      assertExactKeys(devicePolicy, ["mode", "required", "allowedFingerprints"], "deviceBindingPolicy");
      if (devicePolicy.required !== true) throw new MajikLicenseInputError("registered-key device policy must be required");
      if (devicePolicy.allowedFingerprints !== undefined) {
        assertDenseArray(devicePolicy.allowedFingerprints, "deviceBindingPolicy.allowedFingerprints", 256);
        devicePolicy.allowedFingerprints.forEach((fingerprint, index) => assertString(fingerprint, `deviceBindingPolicy.allowedFingerprints[${index}]`, 256));
        uniqueStrings(devicePolicy.allowedFingerprints as string[], "deviceBindingPolicy.allowedFingerprints");
      }
    } else throw new MajikLicenseInputError("Unsupported device binding policy");
  }

  if (payload.revocation !== undefined) {
    const revocation = assertPlainRecord(payload.revocation, "revocation");
    assertExactKeys(revocation, ["revocationId", "statusUrl"], "revocation");
    assertString(revocation.revocationId, "revocation.revocationId", 256);
    if (revocation.statusUrl !== undefined) {
      assertString(revocation.statusUrl, "revocation.statusUrl", 2_048);
      let url: URL;
      try { url = new URL(revocation.statusUrl); } catch { throw new MajikLicenseInputError("revocation.statusUrl must be an absolute URL"); }
      if (url.protocol !== "https:") throw new MajikLicenseInputError("revocation.statusUrl must use HTTPS");
    }
  }

  if (payload.extensions !== undefined) {
    assertDenseArray(payload.extensions, "extensions", limits.maxExtensions);
    const namespaces: string[] = [];
    payload.extensions.forEach((extension, index) => {
      const item = assertPlainRecord(extension, `extensions[${index}]`);
      assertExactKeys(item, ["namespace", "critical", "value"], "extension");
      assertString(item.namespace, "extension.namespace", 256);
      if (typeof item.critical !== "boolean") throw new MajikLicenseInputError("extension.critical must be boolean");
      cloneAndFreezeJson(item.value, limits.maxNestingDepth, "extension.value", new WeakSet<object>(), 0, limits.maxMetadataStringBytes);
      namespaces.push(item.namespace);
    });
    uniqueStrings(namespaces, "extensions.namespace");
  }

  return cloneAndFreezeJson(payload, limits.maxNestingDepth, "payload", new WeakSet<object>(), 0, limits.maxMetadataStringBytes) as unknown as LicensePayloadV1;
}
