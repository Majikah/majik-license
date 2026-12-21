import { describe, expect, it, vi } from "vitest";
import { MajikLicenseAuthorizationError, MajikLicenseInputError } from "../../src/core/errors/index.js";
import { MajikLicenseDraft } from "../../src/core/model/majik-license-draft.js";
import { MajikLicenseIssuer } from "../../src/issuer/majik-license-issuer.js";
import { MajikLicenseRecipient } from "../../src/recipient/majik-license-recipient.js";
import { createFinalizedLicense, createPendingLicense } from "../fixtures/license.js";

const keyProvider = {
  getSubjectKeyBindings: vi.fn(async () => []),
  sign: vi.fn(async () => []),
};

describe("MajikLicenseIssuer facade", () => {
  it("accepts only a validated MajikLicenseDraft", async () => {
    const license = createPendingLicense();
    const issue = vi.fn(async () => license);
    const issuer = new MajikLicenseIssuer({
      issue,
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });

    const draft = MajikLicenseDraft.create({
      schema: "MJKLIC-PAYLOAD",
      schemaVersion: 1,
      licenseId: "license-001",
      issuer: { issuerId: "publisher.example", keyId: "issuer-key", signerId: "issuer-fingerprint" },
      audience: ["com.publisher.desktop"],
      subjects: [{ subjectId: "subject-001" }],
      entitlements: [],
      validity: { issuedAt: "2026-01-01T00:00:00.000Z" },
      acceptancePolicy: { mode: "none" },
    });
    expect(await issuer.issue(draft)).toBe(license);
    expect(issue).toHaveBeenCalledWith(draft, undefined);
    expect(() => issuer.issue({} as never)).toThrow(MajikLicenseInputError);
  });

  it("rejects collection into finalized licenses or finalized recipient responses", async () => {
    const collectAcceptance = vi.fn();
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      collectAcceptance,
      finalize: vi.fn(),
    });
    const pending = createPendingLicense();
    const finalized = createFinalizedLicense();

    expect(() => issuer.collectAcceptance(finalized, pending)).toThrow(MajikLicenseAuthorizationError);
    expect(() => issuer.collectAcceptance(pending, finalized)).toThrow(MajikLicenseAuthorizationError);
    expect(collectAcceptance).not.toHaveBeenCalled();
  });

  it("rejects recipient responses for another license ID", () => {
    const issuer = new MajikLicenseIssuer({
      issue: vi.fn(),
      collectAcceptance: vi.fn(),
      finalize: vi.fn(),
    });
    const pending = createPendingLicense();
    const other = createPendingLicense();
    expect(() => issuer.collectAcceptance(pending, {
      ...other,
      payload: { ...other.payload, licenseId: "different-license" },
    } as never)).toThrow(MajikLicenseAuthorizationError);
  });
});

describe("MajikLicenseRecipient facade", () => {
  it("refuses acceptance when the signed policy is none", () => {
    const accept = vi.fn();
    const recipient = new MajikLicenseRecipient({ accept });
    expect(() => recipient.accept(createPendingLicense("none"), {
      subjectId: "subject-001",
      keyProvider,
    })).toThrow(MajikLicenseAuthorizationError);
    expect(accept).not.toHaveBeenCalled();
  });

  it("requires the subject to have an issuer-designated acceptance binding", () => {
    const accept = vi.fn();
    const recipient = new MajikLicenseRecipient({ accept });
    expect(() => recipient.accept(createPendingLicense("all"), {
      subjectId: "unknown-subject",
      keyProvider,
    })).toThrow(MajikLicenseAuthorizationError);
    expect(accept).not.toHaveBeenCalled();
  });

  it("delegates an eligible acceptance to the local key provider port", async () => {
    const accepted = createPendingLicense("all");
    const accept = vi.fn(async () => accepted);
    const recipient = new MajikLicenseRecipient({ accept });
    const result = await recipient.accept(createPendingLicense("all"), {
      subjectId: "subject-001",
      keyProvider,
    });
    expect(result).toBe(accepted);
    expect(accept).toHaveBeenCalledOnce();
  });

  it("refuses to append acceptance to a finalized license", () => {
    const accept = vi.fn();
    const recipient = new MajikLicenseRecipient({ accept });
    expect(() => recipient.accept(createFinalizedLicense(), {
      subjectId: "subject-001",
      keyProvider,
    })).toThrow(MajikLicenseAuthorizationError);
    expect(accept).not.toHaveBeenCalled();
  });
});
