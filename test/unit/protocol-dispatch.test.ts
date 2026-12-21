import { describe, expect, it } from "vitest";
import { MajikLicenseInputError, MajikLicenseUnsupportedVersionError } from "../../src/core/errors/index.js";
import { MajikLicenseProtocolDispatcher } from "../../src/protocol/dispatch.js";
import type { ProtocolHandler } from "../../src/protocol/protocol-handler.js";

const handler: ProtocolHandler = {
  protocolVersion: 1,
  supportedPayloadSchemaVersions: [1],
  supportedContainerVersions: [1],
  validatePayload: (value) => value,
  validateDocument: (value) => value,
  canonicalizePayload: () => new Uint8Array([1]),
};

describe("MajikLicenseProtocolDispatcher", () => {
  it("dispatches only to the handler for the declared version tuple", () => {
    const dispatcher = new MajikLicenseProtocolDispatcher([handler]);
    const resolved = dispatcher.require({
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 1,
    });

    // The dispatcher intentionally returns a defensive snapshot, not the caller's mutable object.
    expect(resolved).not.toBe(handler);
    expect(Object.isFrozen(resolved)).toBe(true);
    expect(resolved.protocolVersion).toBe(1);
    expect(resolved.validatePayload("payload")).toBe("payload");
    expect(resolved.canonicalizePayload("payload")).toEqual(new Uint8Array([1]));
  });

  it("fails closed for unknown protocol versions", () => {
    const dispatcher = new MajikLicenseProtocolDispatcher([handler]);
    expect(() => dispatcher.require({
      protocolVersion: 2,
      payloadSchemaVersion: 1,
      containerVersion: 1,
    })).toThrow(MajikLicenseUnsupportedVersionError);
  });

  it("rejects unsupported schema/container versions without fallback", () => {
    const dispatcher = new MajikLicenseProtocolDispatcher([handler]);
    expect(() => dispatcher.require({
      protocolVersion: 1,
      payloadSchemaVersion: 2,
      containerVersion: 1,
    })).toThrow(MajikLicenseUnsupportedVersionError);
    expect(() => dispatcher.require({
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 2,
    })).toThrow(MajikLicenseUnsupportedVersionError);
  });

  it("snapshots supported-version declarations so caller mutation cannot change dispatch", () => {
    const mutableSchemas = [1];
    const mutableContainers = [1];
    const mutableHandler: ProtocolHandler = {
      ...handler,
      supportedPayloadSchemaVersions: mutableSchemas,
      supportedContainerVersions: mutableContainers,
    };
    const dispatcher = new MajikLicenseProtocolDispatcher([mutableHandler]);
    mutableSchemas.push(2);
    mutableContainers[0] = 2;
    expect(dispatcher.require({
      protocolVersion: 1,
      payloadSchemaVersion: 1,
      containerVersion: 1,
    })).toBeDefined();
    expect(() => dispatcher.require({
      protocolVersion: 1,
      payloadSchemaVersion: 2,
      containerVersion: 1,
    })).toThrow(MajikLicenseUnsupportedVersionError);
  });

  it("rejects duplicate handler registrations", () => {
    expect(() => new MajikLicenseProtocolDispatcher([handler, handler])).toThrow(MajikLicenseInputError);
  });
});
