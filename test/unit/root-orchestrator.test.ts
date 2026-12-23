import { describe, expect, it, vi } from "vitest";
import {
  MajikLicense,
  MajikLicenseV1Api,
} from "../../src/majik-license.js";
import { MajikLicense as MajikLicenseDocumentV1 } from "../../src/core/model/majik-license.js";
import {
  MajikLicenseConfigurationError,
  MajikLicenseInputError,
  MajikLicenseUnsupportedVersionError,
} from "../../src/core/errors/index.js";
import { MAJIK_LICENSE_DOCUMENT_MODEL, type MajikLicenseDocumentModel } from "../../src/core/model/types.js";
import type { ProtocolHandler } from "../../src/protocol/protocol-handler.js";
import type { LicenseDocumentCodecs } from "../../src/factory/types.js";
import { createLicenseCodecs, createPendingDocument } from "../fixtures/license.js";

function createRoot(options: { codecs?: LicenseDocumentCodecs; additionalProtocolHandlers?: readonly ProtocolHandler[] } = {}) {
  return new MajikLicense({
    codecs: options.codecs ?? createLicenseCodecs(),
    additionalProtocolHandlers: options.additionalProtocolHandlers,
  });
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
});
