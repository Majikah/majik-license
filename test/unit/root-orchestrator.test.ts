import { describe, expect, it, vi } from "vitest";
import {
  MajikLicense,
  MajikLicenseV1Api,
  type MajikLicenseOptions,
} from "../../src/majik-license.js";
import { MajikLicenseDraft } from "../../src/core/model/majik-license-draft.js";
import type { IssueOptions } from "../../src/core/types/options.js";
import { MajikLicense as MajikLicenseDocumentV1 } from "../../src/core/model/majik-license.js";
import {
  MajikLicenseConfigurationError,
  MajikLicenseInputError,
  MajikLicenseUnsupportedVersionError,
} from "../../src/core/errors/index.js";
import { MAJIK_LICENSE_DOCUMENT_MODEL, type MajikLicenseDocumentModel } from "../../src/core/model/types.js";
import type { ProtocolHandler } from "../../src/protocol/protocol-handler.js";
import type { LicenseDocumentCodecs } from "../../src/factory/types.js";
import { createLicenseCodecs, createPendingDocument, createPendingLicense } from "../fixtures/license.js";

function createRoot(options: {
  codecs?: LicenseDocumentCodecs;
  additionalProtocolHandlers?: readonly ProtocolHandler[];
  issuer?: MajikLicenseOptions["issuer"];
} = {}) {
  return new MajikLicense({
    codecs: options.codecs ?? createLicenseCodecs(),
    additionalProtocolHandlers: options.additionalProtocolHandlers,
    issuer: options.issuer,
  });
}

function profileClaims(licenseId: string) {
  return {
    licenseId,
    issuer: {
      issuerId: "publisher.example",
      keyId: "issuer-key",
      signerId: "issuer-fingerprint",
    },
    audience: ["com.publisher.desktop"],
    entitlements: [],
    validity: { issuedAt: "2026-01-01T00:00:00.000Z" },
    acceptancePolicy: { mode: "none" as const },
    activationPolicy: { mode: "none" as const },
  };
}

describe("MajikLicense root orchestrator", () => {
  it("declares V1 as the current default and registers the explicit V1 facade", () => {
    const root = createRoot();
    const document = createPendingDocument();

    expect(MajikLicense.currentProtocolVersion).toBe(1);
    expect(root.v1).toBeInstanceOf(MajikLicenseV1Api);
    expect(root.v1.version).toBe(1);
    expect(root.resolveProtocol(document).protocolVersion).toBe(1);
  });

  it("detects the explicit protocol, payload-schema and container version tuple", () => {
    const document = createPendingDocument();

    expect(MajikLicense.getProtocolVersion(document)).toBe(1);
    expect(MajikLicense.getProtocolDescriptor(document)).toEqual({
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 1,
    });
  });

  it("does not accept a document's extra protocolDescriptor field as trusted model metadata", () => {
    const root = createRoot();
    const document = {
      ...createPendingDocument(),
      protocolDescriptor: {
        protocolVersion: 2,
        payloadSchemaVersion: 2,
        containerVersion: 2,
      },
    };

    expect(MajikLicense.getProtocolVersion(document)).toBe(1);
    expect(() => root.fromJSON(document)).toThrow(MajikLicenseInputError);
  });

  it("accepts an already materialized V1 model for version inspection", () => {
    const root = createRoot();
    const model = root.fromJSON(createPendingDocument());

    expect(model).toBeInstanceOf(MajikLicenseDocumentV1);
    expect(MajikLicense.getProtocolVersion(model)).toBe(1);
    expect(model.protocolVersion).toBe(1);
  });

  it("routes parsed JSON documents through their registered model factory", () => {
    const root = createRoot();
    const model = root.fromJSON(createPendingDocument());

    expect(model).toBeInstanceOf(MajikLicenseDocumentV1);
    if (!(model instanceof MajikLicenseDocumentV1)) {
      throw new Error("Expected the registered V1 document model");
    }
    expect(model.payload.licenseId).toBe("license-001");
    expect(model.toJSON()).toEqual(createPendingDocument());
  });

  it("parses JSON text and auto-dispatches after strict decoding", () => {
    const codecs = createLicenseCodecs();
    const decode = vi.fn(codecs.json.decode);
    const root = createRoot({
      codecs: {
        ...codecs,
        json: { ...codecs.json, decode },
      },
    });
    const model = root.parseJSON(JSON.stringify(createPendingDocument()));

    expect(model.protocolVersion).toBe(1);
    expect(decode).toHaveBeenCalledOnce();
    expect(decode).toHaveBeenCalledWith(expect.any(String), expect.objectContaining({
      rejectDuplicateObjectKeys: true,
      rejectPrototypeSensitiveKeys: true,
    }));
  });

  it("decodes CBOR once, then dispatches using the decoded version tuple", () => {
    const codecs = createLicenseCodecs();
    const decode = vi.fn(codecs.cbor.decode);
    const root = createRoot({
      codecs: {
        ...codecs,
        cbor: { ...codecs.cbor, decode },
      },
    });

    const model = root.fromCBOR(new Uint8Array([0xa1, 0x01]));

    expect(model.protocolVersion).toBe(1);
    expect(decode).toHaveBeenCalledOnce();
  });

  it("auto-selects the representation in deserialize without guessing from document contents", () => {
    const root = createRoot();
    const document = createPendingDocument();

    expect(root.deserialize(document).protocolVersion).toBe(1);
    expect(root.deserialize(JSON.stringify(document)).protocolVersion).toBe(1);
    expect(root.deserialize(new Uint8Array([0xa1, 0x01])).protocolVersion).toBe(1);
  });

  it("fails closed for unknown protocols and unsupported schema/container versions", () => {
    const root = createRoot();
    const document = createPendingDocument();

    expect(() => root.fromJSON({
      ...document,
      protocolVersion: 2,
    })).toThrow(MajikLicenseUnsupportedVersionError);

    expect(() => root.fromJSON({
      ...document,
      payload: { ...document.payload, schemaVersion: 2 },
    })).toThrow(MajikLicenseUnsupportedVersionError);

    expect(() => root.fromJSON({
      ...document,
      containerVersion: 2,
    })).toThrow(MajikLicenseUnsupportedVersionError);
  });

  it("does not invoke another protocol when a declared tuple is invalid", () => {
    const validateV2 = vi.fn((input: unknown) => input);
    const v2Model: MajikLicenseDocumentModel = Object.freeze({
      [MAJIK_LICENSE_DOCUMENT_MODEL]: true as const,
      protocolVersion: 2,
      protocolDescriptor: Object.freeze({
        protocolVersion: 2,
        payloadSchemaVersion: 2,
        containerVersion: 2,
      }),
      document: {},
      payload: {},
      toJSON: () => ({}),
      toBytes: () => new Uint8Array([2]),
    });
    const v2Handler: ProtocolHandler = {
      protocolVersion: 2,
      supportedPayloadSchemaVersions: [2],
      supportedContainerVersions: [2],
      validatePayload: (input) => input,
      validateDocument: validateV2,
      canonicalizePayload: () => new Uint8Array([2]),
      createModel: () => v2Model,
    };
    const root = createRoot({ additionalProtocolHandlers: [v2Handler] });
    const invalidV1 = {
      ...createPendingDocument(),
      payload: {
        ...createPendingDocument().payload,
        schemaVersion: 2,
      },
    };

    expect(() => root.fromJSON(invalidV1)).toThrow(MajikLicenseUnsupportedVersionError);
    expect(validateV2).not.toHaveBeenCalled();
  });

  it("supports registering a future protocol without changing V1 dispatch", () => {
    const document = {
      ...createPendingDocument(),
      protocolVersion: 2,
      containerVersion: 2,
      payload: {
        ...createPendingDocument().payload,
        schemaVersion: 2,
      },
    };
    const expectedModel: MajikLicenseDocumentModel = Object.freeze({
      [MAJIK_LICENSE_DOCUMENT_MODEL]: true as const,
      protocolVersion: 2,
      protocolDescriptor: Object.freeze({
        protocolVersion: 2,
        payloadSchemaVersion: 2,
        containerVersion: 2,
      }),
      document,
      payload: document.payload,
      toJSON: () => document,
      toBytes: () => new Uint8Array([2]),
    });
    const validateDocument = vi.fn((input: unknown) => input);
    const createModel = vi.fn((input: unknown) => {
      validateDocument(input);
      return expectedModel;
    });
    const handler: ProtocolHandler = {
      protocolVersion: 2,
      supportedPayloadSchemaVersions: [2],
      supportedContainerVersions: [2],
      validatePayload: (input) => input,
      validateDocument,
      canonicalizePayload: () => new Uint8Array([2]),
      createModel,
    };
    const root = createRoot({ additionalProtocolHandlers: [handler] });

    expect(root.resolveProtocol(document).protocolVersion).toBe(2);
    const replacementCreateModel = vi.fn(() => expectedModel);
    handler.createModel = replacementCreateModel;
    expect(MajikLicense.getProtocolVersion(expectedModel)).toBe(2);
    expect(MajikLicense.getProtocolDescriptor(expectedModel)).toEqual({
      protocolVersion: 2,
      payloadSchemaVersion: 2,
      containerVersion: 2,
    });
    expect(root.fromJSON(document)).toBe(expectedModel);
    expect(root.fromJSON(expectedModel)).toBe(expectedModel);
    expect(validateDocument).toHaveBeenCalledTimes(2);
    expect(createModel).toHaveBeenCalledTimes(2);
    expect(replacementCreateModel).not.toHaveBeenCalled();
    expect(root.fromJSON(createPendingDocument())).toBeInstanceOf(MajikLicenseDocumentV1);
  });

  it("rejects a handler that returns a model with a different version tuple", () => {
    const document = {
      ...createPendingDocument(),
      protocolVersion: 2,
      containerVersion: 2,
      payload: {
        ...createPendingDocument().payload,
        schemaVersion: 2,
      },
    };
    const mismatchedModel: MajikLicenseDocumentModel = Object.freeze({
      [MAJIK_LICENSE_DOCUMENT_MODEL]: true as const,
      protocolVersion: 2,
      protocolDescriptor: Object.freeze({
        protocolVersion: 2,
        payloadSchemaVersion: 1,
        containerVersion: 2,
      }),
      document,
      payload: document.payload,
      toJSON: () => document,
      toBytes: () => new Uint8Array([2]),
    });
    const handler: ProtocolHandler = {
      protocolVersion: 2,
      supportedPayloadSchemaVersions: [2],
      supportedContainerVersions: [2],
      validatePayload: (input) => input,
      validateDocument: (input) => input,
      canonicalizePayload: () => new Uint8Array([2]),
      createModel: () => mismatchedModel,
    };
    const root = createRoot({ additionalProtocolHandlers: [handler] });

    expect(() => root.fromJSON(document)).toThrow(MajikLicenseConfigurationError);
  });

  it("rejects missing, unsafe and accessor-backed version declarations before dispatch", () => {
    const document = createPendingDocument();
    const missing = { ...document, protocolVersion: undefined };

    expect(() => MajikLicense.getProtocolVersion(missing)).toThrow(MajikLicenseInputError);

    const accessor = { ...document };
    Object.defineProperty(accessor, "protocolVersion", {
      enumerable: true,
      get: () => 1,
    });
    expect(() => MajikLicense.getProtocolVersion(accessor)).toThrow(MajikLicenseInputError);

    expect(() => MajikLicense.getProtocolVersion(new Uint8Array([1]))).toThrow(MajikLicenseInputError);
  });
  it("creates a validated single-user draft from explicit claims", () => {
    const root = createRoot();
    const draft = root.createSingleUserLicenseDraft({
      ...profileClaims("single-user-license"),
      subject: { subjectId: "user-001" },
    });

    expect(draft).toBeInstanceOf(MajikLicenseDraft);
    expect(draft.payload.subjects).toEqual([{ subjectId: "user-001" }]);
    expect(draft.payload.licenseId).toBe("single-user-license");
    expect(Object.isFrozen(draft.payload)).toBe(true);
  });

  it("creates a multi-user draft for two or more distinct subjects", () => {
    const root = createRoot();
    const draft = root.createMultiUserLicenseDraft({
      ...profileClaims("multi-user-license"),
      subjects: [
        { subjectId: "user-001" },
        { subjectId: "user-002" },
      ],
    });

    expect(draft.payload.subjects.map((subject) => subject.subjectId)).toEqual([
      "user-001",
      "user-002",
    ]);
  });

  it("creates perpetual drafts without an expiry timestamp", () => {
    const root = createRoot();
    const draft = root.createPerpetualLicenseDraft({
      ...profileClaims("perpetual-license"),
      subjects: [{ subjectId: "user-001" }],
    });

    expect(draft.payload.validity).toEqual({
      issuedAt: "2026-01-01T00:00:00.000Z",
    });
    expect(draft.payload.validity.expiresAt).toBeUndefined();
  });

  it("rejects an expiry timestamp on a perpetual profile", () => {
    const root = createRoot();
    const validityWithExpiry = {
      issuedAt: "2026-01-01T00:00:00.000Z",
      expiresAt: "2027-01-01T00:00:00.000Z",
    };
    const input = {
      ...profileClaims("not-perpetual"),
      subjects: [{ subjectId: "user-001" }],
      validity: validityWithExpiry,
    };

    expect(() => root.createPerpetualLicenseDraft(input)).toThrow(MajikLicenseInputError);
  });

  it("creates and issues a single-user license through the configured issuer facade", async () => {
    const issued = createPendingLicense();
    let receivedDraft: MajikLicenseDraft | undefined;
    let receivedOptions: IssueOptions | undefined;
    const issue = vi.fn(async (draft: MajikLicenseDraft, options?: IssueOptions) => {
      receivedDraft = draft;
      receivedOptions = options;
      return issued;
    });
    const root = createRoot({ issuer: { issue } });
    const issueOptions: IssueOptions = {};

    const result = await root.issueSingleUserLicense({
      ...profileClaims("issued-single-user-license"),
      subject: { subjectId: "user-001" },
    }, issueOptions);

    expect(result).toBe(issued);
    expect(issue).toHaveBeenCalledOnce();
    expect(issue).toHaveBeenCalledWith(expect.any(MajikLicenseDraft), issueOptions);
    expect(receivedDraft).toBeInstanceOf(MajikLicenseDraft);
    expect(receivedDraft?.payload.subjects).toEqual([{ subjectId: "user-001" }]);
    expect(receivedOptions).toBe(issueOptions);
  });

  it("rejects accessor-backed profile options without executing their getters", () => {
    const root = createRoot();
    const input = {
      ...profileClaims("accessor-profile"),
      subject: { subjectId: "user-001" },
    };
    let invoked = false;
    Object.defineProperty(input, "issuer", {
      enumerable: true,
      get: () => {
        invoked = true;
        throw new Error("getter must not execute");
      },
    });

    expect(() => root.createSingleUserLicenseDraft(input)).toThrow(MajikLicenseInputError);
    expect(invoked).toBe(false);
  });

  it("fails closed when an issue shortcut is used without an issuer facade", () => {
    const root = createRoot();

    expect(() => root.issueSingleUserLicense({
      ...profileClaims("missing-issuer"),
      subject: { subjectId: "user-001" },
    })).toThrow(MajikLicenseConfigurationError);
  });

});
