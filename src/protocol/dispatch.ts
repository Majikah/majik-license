import { MajikLicenseInputError, MajikLicenseUnsupportedVersionError } from "../core/errors/index.js";
import type { ProtocolHandler, ProtocolVersionDescriptor } from "./protocol-handler.js";

/** Strict protocol dispatcher. It never retries another version after dispatch. */
export class MajikLicenseProtocolDispatcher {
  readonly #handlers: ReadonlyMap<number, ProtocolHandler>;

  constructor(handlers: readonly ProtocolHandler[]) {
    const registry = new Map<number, ProtocolHandler>();
    for (const handler of handlers) {
      if (!Number.isSafeInteger(handler.protocolVersion) || handler.protocolVersion < 1) {
        throw new MajikLicenseInputError("Protocol handler version must be a positive safe integer");
      }
      if (registry.has(handler.protocolVersion)) {
        throw new MajikLicenseInputError("Duplicate protocol handler registration", {
          context: { protocolVersion: handler.protocolVersion },
        });
      }
      if (handler.supportedPayloadSchemaVersions.length === 0 || handler.supportedContainerVersions.length === 0) {
        throw new MajikLicenseInputError("Protocol handlers must declare supported schema and container versions");
      }
      registry.set(handler.protocolVersion, handler);
    }
    this.#handlers = registry;
    Object.freeze(this);
  }

  get(protocolVersion: number): ProtocolHandler | undefined {
    return this.#handlers.get(protocolVersion);
  }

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

  dispatch(descriptor: ProtocolVersionDescriptor): ProtocolHandler {
    return this.require(descriptor);
  }
}
