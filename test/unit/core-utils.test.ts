import { describe, expect, it } from "vitest";
import {
  buildLicensePayloadV1,
  buildSignerDescriptorFromBinding,
  buildSignerDescriptorFromTrustedKey,
  compareNumericVersionStrings,
  createLicenseDocumentV1,
  createLicenseDraft,
  decodeBase64Url,
  decodeBase64UrlToBase64,
  encodeBase64,
  encodeBase64Url,
  equalLicenseDigests,
  equalSignerSets,
  equalStringSets,
  hasUniqueStrings,
  inspectLicenseDocumentV1,
  parseLicenseDocumentV1,
  parseLicensePayloadV1,
  sortUniqueStrings,
  stableStringify,
  toExpectedSignerDescriptor,
  toLicenseDigest,
} from "../../src/core/utils/index.js";
import { MajikLicense } from "../../src/core/model/majik-license.js";
import { MajikLicenseDraft } from "../../src/core/model/majik-license-draft.js";
import { MajikLicenseInputError } from "../../src/core/errors/index.js";
import { createFinalizedDocument, createLicenseCodecs, createPendingDocument } from "../fixtures/license.js";
import type { SignerDescriptor } from "../../src/core/types/key.js";
import { assertNoUndefinedFields, requireCanonicalTimestamp, requireString } from "../../src/core/validation/guards.js";

describe("shared validation guards", () => {
  it("validates and returns canonical string values", () => {
    expect(requireString("issuer", "issuerId", 32)).toBe("issuer");
    expect(requireCanonicalTimestamp("2026-01-01T00:00:00.000Z", "issuedAt"))
      .toBe("2026-01-01T00:00:00.000Z");
    expect(() => requireString("", "issuerId", 32)).toThrow(MajikLicenseInputError);
    expect(() => requireCanonicalTimestamp("2026-01-01", "issuedAt"))
      .toThrow(MajikLicenseInputError);
  });

  it("rejects explicit undefined record properties", () => {
    expect(() => assertNoUndefinedFields({ optional: undefined }, "payload"))
      .toThrow(MajikLicenseInputError);
  });
});

describe("core utility primitives", () => {
  it("encodes and decodes canonical unpadded Base64url", () => {
    const bytes = new TextEncoder().encode("abc");
    expect(encodeBase64(bytes)).toBe("YWJj");
    expect(encodeBase64Url(bytes)).toBe("YWJj");
    expect(encodeBase64(new Uint8Array([97]))).toBe("YQ==");
    expect(encodeBase64Url(new Uint8Array([97]))).toBe("YQ");
    expect(Array.from(decodeBase64Url("YWJj"))).toEqual([97, 98, 99]);
    expect(decodeBase64UrlToBase64("YWJj")).toBe("YWJj");
  });

  it("rejects non-canonical and malformed Base64url", () => {
    for (const value of ["", "A", "YWJj=", "AB", "a b", 42, null]) {
      expect(() => decodeBase64Url(value)).toThrow(MajikLicenseInputError);
    }
  });

  it("sorts and compares string sets with explicit duplicate handling", () => {
    expect(sortUniqueStrings(["z", "a", "z", "b"])).toEqual(["a", "b", "z"]);
    expect(hasUniqueStrings(["a", "b", "c"])).toBe(true);
    expect(hasUniqueStrings(["a", "b", "a"])).toBe(false);
    expect(equalStringSets(["a", "b", "a"], ["b", "a"])).toBe(true);
    expect(equalStringSets(["a", "b", "a"], ["b", "a"], { rejectDuplicates: true })).toBe(false);
    expect(equalStringSets(["a", "b"], ["a", "c"])).toBe(false);
  });

  it("rejects circular values during stable serialization", () => {
    const cyclic: { self?: unknown } = {};
    cyclic.self = cyclic;
    expect(() => stableStringify(cyclic)).toThrow(MajikLicenseInputError);
  });

  it("rejects non-JSON values and unsafe object or array structures", () => {
    const sparse = new Array(1);
    const accessor = Object.defineProperty({}, "value", {
      enumerable: true,
      get: () => "side effect",
    });
    expect(() => stableStringify({ value: undefined })).toThrow(MajikLicenseInputError);
    expect(() => stableStringify(sparse)).toThrow(MajikLicenseInputError);
    expect(() => stableStringify(accessor)).toThrow(MajikLicenseInputError);
    expect(() => stableStringify({ value: 1.5 })).toThrow(MajikLicenseInputError);
    expect(() => stableStringify({ value: 1n })).toThrow(MajikLicenseInputError);
  });

  it("serializes nested JSON objects with stable key ordering", () => {
    expect(stableStringify({ z: 1, a: { y: true, b: null } }))
      .toBe(stableStringify({ a: { b: null, y: true }, z: 1 }));
  });

  it("builds trusted signer descriptors and preserves caller key-length limits", () => {
    const trusted = {
      signerId: "trusted-authority",
      keys: [{
        keyId: "classic:ed25519",
        algorithmId: "classic:ed25519",
        encoding: "base64url" as const,
        publicKey: "YWJj",
      }],
    };
    const result = buildSignerDescriptorFromTrustedKey(trusted, ["classic:ed25519"]);
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.descriptor.signerId).toBe("trusted-authority");
      expect(result.descriptor.keys[0]?.publicKey).toBe("YWJj");
    }
    expect(buildSignerDescriptorFromTrustedKey(trusted, ["classic:ed25519"], {
      maximumPublicKeyLength: 2,
      publicKeyField: "activationAuthority.publicKey",
    })).toMatchObject({ success: false, reason: "invalid-public-key" });
  });

  it("builds subject signer descriptors using the exact issuer algorithm set", () => {
    const result = buildSignerDescriptorFromBinding({
      fingerprint: "subject-key-fingerprint",
      keys: [
        {
          keyId: "classic:ed25519",
          algorithmId: "classic:ed25519",
          encoding: "base64url",
          publicKey: "YWJj",
        },
      ],
    }, ["classic:ed25519"]);
    expect(result.success).toBe(true);
    if (result.success) {
      expect(result.descriptor).toEqual({
        signerId: "subject-key-fingerprint",
        keys: [{
          keyId: "classic:ed25519",
          algorithmId: "classic:ed25519",
          encoding: "base64url",
          publicKey: "YWJj",
        }],
      });
    }

    expect(buildSignerDescriptorFromBinding({
      fingerprint: "subject-key-fingerprint",
      keys: [{
        keyId: "ed25519",
        algorithmId: "classic:ed25519",
        encoding: "base64url",
        publicKey: "YWJj",
      }],
    }, ["classic:ed25519"])).toEqual({ success: false, reason: "non-canonical-key" });

    expect(buildSignerDescriptorFromBinding({
      fingerprint: "subject-key-fingerprint",
      keys: [],
    }, ["classic:ed25519"])).toEqual({ success: false, reason: "algorithm-set-mismatch" });
  });

  it("normalizes signer descriptors and compares signer sets independent of order", () => {
    const first: SignerDescriptor = {
      signerId: "signer-a",
      keys: [
        { keyId: "classic:ed25519", algorithmId: "classic:ed25519", encoding: "base64url", publicKey: "YWJj" },
        { keyId: "pq:ml-dsa-87", algorithmId: "pq:ml-dsa-87", encoding: "base64url", publicKey: "ZGVm" },
      ],
    };
    const second: SignerDescriptor = {
      signerId: "signer-a",
      keys: [...first.keys].reverse(),
    };
    const resolveKeyIds = (ids: readonly string[]) => ids;
    const expected = toExpectedSignerDescriptor(first, resolveKeyIds);
    expect(expected).toEqual({
      signerId: "signer-a",
      keys: [
        { id: "classic:ed25519", publicKey: "YWJj" },
        { id: "pq:ml-dsa-87", publicKey: "ZGVm" },
      ],
    });
    expect(equalSignerSets([expected], [toExpectedSignerDescriptor(second, resolveKeyIds)])).toBe(true);
  });

  it("maps and compares normalized license digests", () => {
    const digest = toLicenseDigest({ alg: "hash:sha-256", hash: "ab".repeat(32) });
    expect(digest).toEqual({ algorithm: "sha-256", value: "ab".repeat(32) });
    expect(equalLicenseDigests(digest, { ...digest })).toBe(true);
    expect(equalLicenseDigests(digest, { ...digest, value: "cd".repeat(32) })).toBe(false);
  });

  it("compares dotted numeric versions without precision loss", () => {
    expect(compareNumericVersionStrings("1.2.10", "1.2.9")).toBe(1);
    expect(compareNumericVersionStrings("1.2", "1.2.0")).toBe(0);
    expect(compareNumericVersionStrings("999999999999999999999", "2")).toBe(1);
    expect(compareNumericVersionStrings("1.2-beta", "1.2")).toBeUndefined();
  });
});

describe("public license utilities", () => {
  it("builds and parses validated V1 payloads", () => {
    const input = createPendingDocument().payload;
    expect(buildLicensePayloadV1(input)).toEqual(parseLicensePayloadV1(input));
  });

  it("creates an immutable draft through the existing validator", () => {
    const draft = createLicenseDraft(createPendingDocument().payload);
    expect(draft).toBeInstanceOf(MajikLicenseDraft);
    expect(Object.isFrozen(draft.payload)).toBe(true);
  });

  it("creates and parses an immutable V1 document model", () => {
    const input = createPendingDocument();
    const created = createLicenseDocumentV1(input, createLicenseCodecs());
    const parsed = parseLicenseDocumentV1(input);
    expect(created).toBeInstanceOf(MajikLicense);
    expect(parsed).toEqual(input);
    expect(created.toJSON()).toEqual(parsed);
  });

  it("inspects pending and finalized documents without asserting verification", () => {
    const pending = inspectLicenseDocumentV1(createPendingDocument());
    const finalized = inspectLicenseDocumentV1(createFinalizedDocument());
    expect(pending.lifecycleState).toBe("pending");
    expect(finalized.lifecycleState).toBe("finalized");
    expect(pending.verificationStatus).toBe("unverified");
    expect(finalized.verificationStatus).toBe("unverified");
    expect(pending.licenseId).toBe("license-001");
    expect(pending.subjectCount).toBe(1);
    expect(Object.isFrozen(pending)).toBe(true);
  });
});
