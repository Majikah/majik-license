import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { CborXDeterministicCodec } from "../../src/core/cbor/cbor-x-codec.js";
import { MJKLIC_V1_CBOR_OPTIONS, type CborValue } from "../../src/core/cbor/types.js";
import {
  MJKLIC_V1_ACCEPTANCE_DOMAIN,
  MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN,
  MJKLIC_V1_FINALIZATION_DOMAIN,
  MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN,
  MJKLIC_V1_SUBJECT_SESSION_DOMAIN,
  MJKLIC_V1_DEVICE_SESSION_DOMAIN,
  MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN,
} from "../../src/protocol/v1/canonical.js";

interface CborVector {
  readonly id: string;
  readonly value: CborValue;
  readonly hex: string;
}

interface DomainVector {
  readonly id: string;
  readonly domain: string;
  readonly domainHex: string;
  readonly signedContentHex: string;
}

interface VectorSet {
  readonly vectorSet: "MJKLIC-V1-CONFORMANCE";
  readonly version: 1;
  readonly payloadUtf8: string;
  readonly cborVectors: readonly CborVector[];
  readonly domainVectors: readonly DomainVector[];
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function asRecord(value: unknown, field: string): Record<string, unknown> {
  if (!isPlainRecord(value)) throw new Error(field + " must be a plain object");
  return value;
}

function asArray(value: unknown, field: string): readonly unknown[] {
  if (!Array.isArray(value)) throw new Error(field + " must be an array");
  return value;
}

function asString(value: unknown, field: string): string {
  if (typeof value !== "string") throw new Error(field + " must be a string");
  return value;
}

function isCborValue(value: unknown, depth = 0): value is CborValue {
  if (depth > 16) return false;
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean" ||
    value instanceof Uint8Array
  ) return true;
  if (typeof value === "number") return Number.isSafeInteger(value);
  if (Array.isArray(value)) return value.every((item) => isCborValue(item, depth + 1));
  if (typeof value !== "object") return false;
  if (value instanceof Map) {
    return [...value.entries()].every(([key, item]) =>
      typeof key === "string" && isCborValue(item, depth + 1));
  }
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return false;
  return Object.values(value).every((item) => isCborValue(item, depth + 1));
}

function parseCborVector(value: unknown, index: number): CborVector {
  const record = asRecord(value, "cborVectors[" + index + "]");
  if (!isCborValue(record.value)) {
    throw new Error("cborVectors[" + index + "].value is not a supported deterministic-CBOR value");
  }
  return Object.freeze({
    id: asString(record.id, "cborVectors[" + index + "].id"),
    value: record.value,
    hex: asString(record.hex, "cborVectors[" + index + "].hex"),
  });
}

function parseDomainVector(value: unknown, index: number): DomainVector {
  const record = asRecord(value, "domainVectors[" + index + "]");
  return Object.freeze({
    id: asString(record.id, "domainVectors[" + index + "].id"),
    domain: asString(record.domain, "domainVectors[" + index + "].domain"),
    domainHex: asString(record.domainHex, "domainVectors[" + index + "].domainHex"),
    signedContentHex: asString(record.signedContentHex, "domainVectors[" + index + "].signedContentHex"),
  });
}

function parseVectorSet(input: unknown): VectorSet {
  const record = asRecord(input, "vectorSet");
  if (record.vectorSet !== "MJKLIC-V1-CONFORMANCE" || record.version !== 1) {
    throw new Error("Unsupported MJKLIC conformance vector-set version");
  }
  const cborVectors = asArray(record.cborVectors, "cborVectors").map(parseCborVector);
  const domainVectors = asArray(record.domainVectors, "domainVectors").map(parseDomainVector);
  return Object.freeze({
    vectorSet: "MJKLIC-V1-CONFORMANCE",
    version: 1,
    payloadUtf8: asString(record.payloadUtf8, "payloadUtf8"),
    cborVectors: Object.freeze(cborVectors),
    domainVectors: Object.freeze(domainVectors),
  });
}

function fromHex(value: string): Uint8Array {
  if (!/^(?:[0-9a-f]{2})+$/.test(value)) throw new Error("Expected lowercase, even-length hexadecimal");
  return Uint8Array.from(value.match(/.{2}/g) ?? [], (byte) => Number.parseInt(byte, 16));
}

function toHex(value: Uint8Array): string {
  return Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function concat(left: Uint8Array, right: Uint8Array): Uint8Array {
  const combined = new Uint8Array(left.byteLength + right.byteLength);
  combined.set(left);
  combined.set(right, left.byteLength);
  return combined;
}

const vectorPath = fileURLToPath(
  new URL("../vectors/phase6-v1-conformance-vectors.json", import.meta.url),
);
const parsedVectors: unknown = JSON.parse(readFileSync(vectorPath, "utf8"));
const vectors = parseVectorSet(parsedVectors);

describe("Phase 6 published MJKLIC V1 conformance vectors", () => {
  it("matches every versioned RFC 8949 core-deterministic CBOR byte vector", () => {
    const codec = new CborXDeterministicCodec();
    const ids = new Set<string>();

    for (const vector of vectors.cborVectors) {
      expect(ids.has(vector.id), "duplicate CBOR vector ID " + vector.id).toBe(false);
      ids.add(vector.id);
      const encoded = codec.encode(vector.value, MJKLIC_V1_CBOR_OPTIONS);
      expect(toHex(encoded), vector.id).toBe(vector.hex);
      expect(Array.from(encoded), vector.id).toEqual(Array.from(fromHex(vector.hex)));
    }

    expect(ids.size).toBe(vectors.cborVectors.length);
  });

  it("matches every purpose domain and exact domain-plus-payload byte vector", () => {
    const domains = new Map<string, string>([
      ["license-payload", MJKLIC_V1_LICENSE_PAYLOAD_DOMAIN],
      ["recipient-acceptance", MJKLIC_V1_ACCEPTANCE_DOMAIN],
      ["finalization", MJKLIC_V1_FINALIZATION_DOMAIN],
      ["activation-receipt", MJKLIC_V1_ACTIVATION_RECEIPT_DOMAIN],
      ["subject-session", MJKLIC_V1_SUBJECT_SESSION_DOMAIN],
      ["device-session", MJKLIC_V1_DEVICE_SESSION_DOMAIN],
      ["subject-enrollment", MJKLIC_V1_SUBJECT_ENROLLMENT_DOMAIN],
    ]);
    const payloadBytes = new TextEncoder().encode(vectors.payloadUtf8);
    const ids = new Set<string>();

    for (const vector of vectors.domainVectors) {
      expect(ids.has(vector.id), "duplicate domain vector ID " + vector.id).toBe(false);
      ids.add(vector.id);
      const implementationDomain = domains.get(vector.id);
      expect(implementationDomain, "unknown protocol domain " + vector.id).toBeDefined();
      expect(vector.domain).toBe(implementationDomain);
      const domainBytes = new TextEncoder().encode(vector.domain);
      expect(toHex(domainBytes), vector.id + " domain").toBe(vector.domainHex);
      expect(
        toHex(concat(domainBytes, payloadBytes)),
        vector.id + " signed content",
      ).toBe(vector.signedContentHex);
      expect(Array.from(fromHex(vector.domainHex))).toEqual(Array.from(domainBytes));
    }

    expect(ids.size).toBe(domains.size);
  });
});
