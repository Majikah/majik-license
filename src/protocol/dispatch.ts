import { MajikLicenseInputError, MajikLicenseUnsupportedVersionError } from "../core/errors/index.js";
import type { ProtocolHandler, ProtocolModelContext, ProtocolVersionDescriptor } from "./protocol-handler.js";

/** Strict protocol dispatcher. It never retries another version after dispatch. */
export class MajikLicenseProtocolDispatcher {
  readonly #handlers: ReadonlyMap<number, ProtocolHandler>;

  /** Register protocol handlers and reject duplicate or invalid version declarations. */
  constructor(handlers: readonly ProtocolHandler[]) {
    if (!Array.isArray(handlers)) {
      throw new MajikLicenseInputError("Protocol handlers must be provided as an array");
    }
    // Array.isArray narrows readonly arrays to any[] in TypeScript's standard
    // library declaration. Restore the constructor's declared contract after
    // the runtime array check before inspecting individual handler entries.
    const registeredHandlers: readonly ProtocolHandler[] = handlers;
    const registry = new Map<number, ProtocolHandler>();
    for (const handler of registeredHandlers) {
      if (!Number.isSafeInteger(handler.protocolVersion) || handler.protocolVersion < 1) {
        throw new MajikLicenseInputError("Protocol handler version must be a positive safe integer");
      }
      if (registry.has(handler.protocolVersion)) {
        throw new MajikLicenseInputError("Duplicate protocol handler registration", {
          context: { protocolVersion: handler.protocolVersion },
        });
      }
      if (!Array.isArray(handler.supportedPayloadSchemaVersions) ||
          !Array.isArray(handler.supportedContainerVersions) ||
          handler.supportedPayloadSchemaVersions.length === 0 ||
          handler.supportedContainerVersions.length === 0 ||
          typeof handler.validatePayload !== "function" ||
          typeof handler.validateDocument !== "function" ||
          typeof handler.canonicalizePayload !== "function" ||
          (handler.createModel !== undefined && typeof handler.createModel !== "function") ||
          (handler.decodeWireDocument !== undefined && typeof handler.decodeWireDocument !== "function")) {
        throw new MajikLicenseInputError("Protocol handlers must declare supported versions and all required operations");
      }
      const schemaVersions: number[] = [...handler.supportedPayloadSchemaVersions];
      const containerVersions: number[] = [...handler.supportedContainerVersions];
      const supportedVersions: number[] = [...schemaVersions, ...containerVersions];
      for (const version of supportedVersions) {
        if (!Number.isSafeInteger(version) || version < 1) {
          throw new MajikLicenseInputError("Supported schema and container versions must be positive safe integers");
        }
      }
      if (new Set(schemaVersions).size !== schemaVersions.length ||
          new Set(containerVersions).size !== containerVersions.length) {
        throw new MajikLicenseInputError("Supported schema/container version declarations must be unique");
      }
      // Capture method references at registration so later mutation of a
      // caller-owned handler cannot silently replace registered protocol logic.
      const validatePayload = handler.validatePayload;
      const validateDocument = handler.validateDocument;
      const canonicalizePayload = handler.canonicalizePayload;
      const createModel = handler.createModel;
      const decodeWireDocument = handler.decodeWireDocument;
      const snapshot: ProtocolHandler = Object.freeze({
        protocolVersion: handler.protocolVersion,
        supportedPayloadSchemaVersions: Object.freeze(schemaVersions),
        supportedContainerVersions: Object.freeze(containerVersions),
        validatePayload: (input: unknown) => validatePayload.call(handler, input),
        validateDocument: (input: unknown) => validateDocument.call(handler, input),
        canonicalizePayload: (payload: unknown) => canonicalizePayload.call(handler, payload),
        ...(createModel
          ? { createModel: (document: unknown, context: ProtocolModelContext) => createModel.call(handler, document, context) }
          : {}),
        ...(decodeWireDocument
          ? { decodeWireDocument: (input: unknown) => decodeWireDocument.call(handler, input) }
          : {}),
      });
      registry.set(handler.protocolVersion, snapshot);
    }
    this.#handlers = registry;
    Object.freeze(this);
  }

  /** Return a registered handler for a protocol version, if one exists. */
  get(protocolVersion: number): ProtocolHandler | undefined {
    return this.#handlers.get(protocolVersion);
  }

  /** Resolve a handler and fail when the protocol, payload schema, or container version is unsupported. */
  require(descriptor: ProtocolVersionDescriptor): ProtocolHandler {
    const handler = this.#handlers.get(descriptor.protocolVersion);
    if (!handler) {
      throw new MajikLicenseUnsupportedVersionError("Unsupported MJKLIC protocol version", {
        context: { protocolVersion: descriptor.protocolVersion },
      });
    }
    if (!handler.supportedPayloadSchemaVersions.includes(descriptor.payloadSchemaVersion)) {
      throw new MajikLicenseUnsupportedVersionError("Unsupported MJKLIC payload schema version", {
        context: { protocolVersion: descriptor.protocolVersion, payloadSchemaVersion: descriptor.payloadSchemaVersion },
      });
    }
    if (!handler.supportedContainerVersions.includes(descriptor.containerVersion)) {
      throw new MajikLicenseUnsupportedVersionError("Unsupported MJKLIC container version", {
        context: { protocolVersion: descriptor.protocolVersion, containerVersion: descriptor.containerVersion },
      });
    }
    return handler;
  }

  /** Alias for strict version-tuple resolution through require(). */
  dispatch(descriptor: ProtocolVersionDescriptor): ProtocolHandler {
    return this.require(descriptor);
  }
}
