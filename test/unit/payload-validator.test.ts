import { describe, expect, it } from "vitest";
import { MajikLicensePolicyError, MajikLicenseValidityError } from "../../src/core/errors/index.js";
import { validateLicensePayloadV1 } from "../../src/core/validation/payload-validator.js";
import { MajikLicenseDraft } from "../../src/core/model/majik-license-draft.js";

interface TestPayload {
  schema: string;
  schemaVersion: number;
  licenseId: string;
  issuer: Record<string, unknown>;
  audience: string[];
  subjects: Array<{ subjectId: string; [key: string]: unknown }>;
  entitlements: Array<{ name: string; [key: string]: unknown }>;
  validity: Record<string, string>;
  acceptancePolicy: { mode: string; [key: string]: unknown };
  extensions?: Array<Record<string, unknown>>;
  relationships?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

const basePayload = (): TestPayload => ({
  schema: "MJKLIC-PAYLOAD",
  schemaVersion: 1,
  licenseId: "license-001",
  issuer: { issuerId: "publisher.example", keyId: "issuer-key-1", signerId: "issuer-fingerprint" },
  audience: ["com.publisher.desktop"],
  subjects: [{ subjectId: "subject-001" }],
  entitlements: [],
  validity: { issuedAt: "2026-01-01T00:00:00.000Z" },
  acceptancePolicy: { mode: "none" },
});

describe("validateLicensePayloadV1", () => {
  it("accepts a minimal provider-neutral single-subject license payload", () => {
    const payload = validateLicensePayloadV1(basePayload());
    expect(payload.schemaVersion).toBe(1);
    expect(payload.subjects).toHaveLength(1);
    expect(payload.acceptancePolicy).toEqual({ mode: "none" });
  });

  it("rejects duplicate subjects and audiences", () => {
    const duplicateSubjects = basePayload();
    duplicateSubjects.subjects.push({ subjectId: "subject-001" });
    expect(() => validateLicensePayloadV1(duplicateSubjects)).toThrow(/unique/);

    const duplicateAudience = basePayload();
    duplicateAudience.audience.push("com.publisher.desktop");
    expect(() => validateLicensePayloadV1(duplicateAudience)).toThrow(/unique/);
  });

  it("rejects unsupported schema identifiers, schema versions and unknown fields", () => {
    expect(() => validateLicensePayloadV1({ ...basePayload(), schema: "OTHER" })).toThrow(/schema identifier/);
    expect(() => validateLicensePayloadV1({ ...basePayload(), schemaVersion: 2 })).toThrow(/schema version/);
    expect(() => validateLicensePayloadV1({ ...basePayload(), unexpected: true })).toThrow(/unsupported field/);
  });

  it("rejects invalid and non-increasing validity timestamps", () => {
    expect(() => validateLicensePayloadV1({ ...basePayload(), validity: { issuedAt: "yesterday" } })).toThrow();
    expect(() => validateLicensePayloadV1({
      ...basePayload(),
      validity: { issuedAt: "2026-01-01T00:00:00.000Z", expiresAt: "2026-01-01T00:00:00.000Z" },
    })).toThrow(MajikLicenseValidityError);
  });

  it("enforces threshold bounds", () => {
    expect(() => validateLicensePayloadV1({
      ...basePayload(),
      acceptancePolicy: { mode: "threshold", threshold: 2 },
    })).toThrow(MajikLicensePolicyError);
  });

  it("requires unique, issuer-enrolled acceptance bindings for all/threshold", () => {
    const payload = basePayload();
    payload.subjects = [
      {
        subjectId: "subject-A",
        acceptanceKeyBindingFingerprint: "fingerprint-shared",
        keyBindings: [{ fingerprint: "fingerprint-shared", keys: [{ keyId: "ed25519", algorithmId: "classic:ed25519", encoding: "base64url", publicKey: "YWJj" }] }],
      },
      {
        subjectId: "subject-B",
        acceptanceKeyBindingFingerprint: "fingerprint-shared",
        keyBindings: [{ fingerprint: "fingerprint-shared", keys: [{ keyId: "ed25519", algorithmId: "classic:ed25519", encoding: "base64url", publicKey: "ZGVm" }] }],
      },
    ];
    payload.acceptancePolicy = { mode: "all" };
    expect(() => validateLicensePayloadV1(payload)).toThrow(/unique/);
  });

  it("does not confuse a subject ID equal to 'license' with the license scope", () => {
    const payload = basePayload();
    payload.subjects = [{
      subjectId: "license",
      acceptanceKeyBindingFingerprint: "fingerprint-license-subject",
      keyBindings: [{
        fingerprint: "fingerprint-license-subject",
        keys: [{ keyId: "ed25519", algorithmId: "classic:ed25519", encoding: "base64url", publicKey: "YWJj" }],
      }],
      entitlements: [{
        name: "subject.feature",
        scope: { kind: "subject", subjectId: "license" },
        quantity: 1,
      }],
    }];
    payload.acceptancePolicy = { mode: "all" };
    expect(validateLicensePayloadV1(payload).subjects[0]?.subjectId).toBe("license");
  });

  it("rejects overlapping license-scoped and subject-scoped entitlement names", () => {
    const payload = basePayload();
    payload.entitlements = [{ name: "feature.export", scope: { kind: "license" }, value: true }];
    payload.subjects[0] = {
      subjectId: "subject-001",
      entitlements: [{ name: "feature.export", scope: { kind: "subject", subjectId: "subject-001" }, value: false }],
    };
    expect(() => validateLicensePayloadV1(payload)).toThrow(/cannot share a name/);
  });

  it("rejects non-safe-integer numeric extension values", () => {
    const payload = basePayload();
    payload.extensions = [{ namespace: "publisher.example", critical: false, value: { decimal: 1.5 } }];
    expect(() => validateLicensePayloadV1(payload)).toThrow(/safe integers/);
  });

  it("rejects accessor, non-enumerable, inherited and custom-array properties", () => {
    const accessorPayload = basePayload();
    Object.defineProperty(accessorPayload, "issuer", { enumerable: true, get() { return accessorPayload.issuer; } });
    expect(() => validateLicensePayloadV1(accessorPayload)).toThrow(/data properties/);

    const nonEnumerablePayload = basePayload();
    Object.defineProperty(nonEnumerablePayload, "issuer", { enumerable: false, value: nonEnumerablePayload.issuer });
    expect(() => validateLicensePayloadV1(nonEnumerablePayload)).toThrow(/enumerable data properties/);

    const inherited = Object.create({ injected: true }) as TestPayload;
    Object.assign(inherited, basePayload());
    expect(() => validateLicensePayloadV1(inherited)).toThrow(/inherited properties/);

    const customArray = basePayload();
    Object.defineProperty(customArray.audience, "hidden", { enumerable: false, value: "not-audience" });
    expect(() => validateLicensePayloadV1(customArray)).toThrow(/custom or symbol properties/);
  });

  it("enforces caller-configured string byte bounds for metadata", () => {
    const payload = basePayload();
    payload.extensions = [{ namespace: "publisher.example", critical: false, value: { note: "a".repeat(100) } }];
    expect(() => validateLicensePayloadV1(payload, { maxMetadataStringBytes: 64 })).toThrow(/byte limit/);
  });

  it("rejects self-referential license relationships and duplicate targets", () => {
    const self = basePayload();
    self.relationships = [{ kind: "supersedes", licenseId: "license-001" }];
    expect(() => validateLicensePayloadV1(self)).toThrow(/cannot supersede or revoke itself/);

    const duplicate = basePayload();
    duplicate.relationships = [
      { kind: "supersedes", licenseId: "license-old" },
      { kind: "revokes", licenseId: "license-old" },
    ];
    expect(() => validateLicensePayloadV1(duplicate)).toThrow(/unique/);
  });

  it("returns a deeply immutable draft snapshot instead of retaining caller-owned objects", () => {
    const input = basePayload();
    const draft = MajikLicenseDraft.create(input);
    input.issuer.issuerId = "attacker.example";
    expect(draft.payload.issuer.issuerId).toBe("publisher.example");
    expect(Object.isFrozen(draft.payload)).toBe(true);
    expect(Object.isFrozen(draft.payload.issuer)).toBe(true);
  });
});
