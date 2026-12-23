import {
  MajikLicenseInputError,
  MajikLicenseParseError,
} from "../../core/errors/index.js";
import { assertPlainRecord } from "../../core/validation/guards.js";
import type { CborValue } from "../../core/cbor/types.js";
import type { LicensePayloadV1 } from "../../core/types/payload.js";

/**
 * Convert a validated JSON-shaped value into the CBOR model without asserting
 * that a domain interface has a CBOR index signature. This also detaches all
 * mutable byte strings and rejects values outside the protocol data model.
 */
export function toV1CborValue(input: unknown, field = "value"): CborValue {
  if (input === null || typeof input === "string" || typeof input === "boolean") return input;
  if (typeof input === "number") {
    if (!Number.isSafeInteger(input)) {
      throw new MajikLicenseInputError(`${field} must be a safe integer`);
    }
    return Object.is(input, -0) ? 0 : input;
  }
  if (input instanceof Uint8Array) return Uint8Array.from(input);
  if (input instanceof Map) {
    const result = new Map<string, CborValue>();
    for (const [key, value] of input) {
      if (typeof key !== "string" || result.has(key)) {
        throw new MajikLicenseInputError(`${field} map keys must be unique strings`);
      }
      result.set(key, toV1CborValue(value, `${field}.${key}`));
    }
    return result;
  }
  if (Array.isArray(input)) {
    return input.map((item, index) => toV1CborValue(item, `${field}[${index}]`));
  }
  if (typeof input !== "object" || input === null) {
    throw new MajikLicenseInputError(`${field} contains a value unsupported by the MJKLIC CBOR model`);
  }
  const prototype = Object.getPrototypeOf(input);
  if (prototype !== Object.prototype && prototype !== null) {
    throw new MajikLicenseInputError(`${field} must be a plain object`);
  }
  const result: Record<string, CborValue> = Object.create(null);
  for (const key of Reflect.ownKeys(input)) {
    if (typeof key !== "string") {
      throw new MajikLicenseInputError(`${field} must not contain symbol keys`);
    }
    const descriptor = Object.getOwnPropertyDescriptor(input, key);
    if (!descriptor || !descriptor.enumerable || !("value" in descriptor) || descriptor.get || descriptor.set) {
      throw new MajikLicenseInputError(`${field} must contain enumerable data properties only`);
    }
    if (key === "__proto__" || key === "prototype" || key === "constructor") {
      throw new MajikLicenseInputError(`${field} contains a prototype-sensitive key`);
    }
    result[key] = toV1CborValue(descriptor.value, `${field}.${key}`);
  }
  return result;
}

/**
 * Convert canonical unpadded Base64url public-key bytes to a CBOR byte string.
 * This function is called only for SubjectKeyBinding.keys[].publicKey; it does
 * not recursively convert arbitrary metadata strings.
 */
function base64UrlToBytes(value: unknown, field: string): Uint8Array {
  if (typeof value !== "string" || value.length === 0 ||
      !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) {
    throw new MajikLicenseInputError(`${field} must be canonical unpadded Base64url`);
  }
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - value.length % 4) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch (error) {
    throw new MajikLicenseInputError(`${field} is not valid Base64url`, { cause: error });
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (bytesToBase64Url(bytes) !== value) {
    throw new MajikLicenseInputError(`${field} must use canonical unpadded Base64url`);
  }
  return bytes;
}

function bytesToBase64Url(value: Uint8Array): string {
  let binary = "";
  for (const byte of value) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
}

function base64UrlFromBytes(value: unknown, field: string): string {
  if (!(value instanceof Uint8Array)) {
    throw new MajikLicenseParseError(`${field} must be a CBOR byte string`);
  }
  return bytesToBase64Url(value);
}

/** Map the normalized V1 payload to its CBOR-native wire data model. */
export function v1PayloadToCborWire(payload: LicensePayloadV1): CborValue {
  const subjects = payload.subjects.map((subject, subjectIndex) => ({
    ...subject,
    ...(subject.keyBindings !== undefined
      ? {
          keyBindings: subject.keyBindings.map((binding, bindingIndex) => ({
            ...binding,
            keys: binding.keys.map((key, keyIndex) => ({
              ...key,
              publicKey: base64UrlToBytes(
                key.publicKey,
                `payload.subjects[${subjectIndex}].keyBindings[${bindingIndex}].keys[${keyIndex}].publicKey`,
              ),
            })),
          })),
        }
      : {}),
  }));
  return toV1CborValue({ ...payload, subjects }, "payload");
}

/** Restore schema-defined public-key byte strings; validation owns domain construction. */
export function v1PayloadFromCborWire(input: unknown): unknown {
  const payload = assertPlainRecord(input, "payload");
  if (!Array.isArray(payload.subjects)) {
    throw new MajikLicenseParseError("CBOR payload.subjects must be an array");
  }
  const subjects = payload.subjects.map((subjectInput, subjectIndex) => {
    const subject = assertPlainRecord(subjectInput, `payload.subjects[${subjectIndex}]`);
    if (subject.keyBindings === undefined) return subject;
    if (!Array.isArray(subject.keyBindings)) {
      throw new MajikLicenseParseError(`payload.subjects[${subjectIndex}].keyBindings must be an array`);
    }
    const keyBindings = subject.keyBindings.map((bindingInput, bindingIndex) => {
      const binding = assertPlainRecord(bindingInput, `keyBindings[${bindingIndex}]`);
      if (!Array.isArray(binding.keys)) {
        throw new MajikLicenseParseError(`keyBindings[${bindingIndex}].keys must be an array`);
      }
      const keys = binding.keys.map((keyInput, keyIndex) => {
        const key = assertPlainRecord(keyInput, `keyBindings[${bindingIndex}].keys[${keyIndex}]`);
        return {
          ...key,
          publicKey: base64UrlFromBytes(
            key.publicKey,
            `payload.subjects[${subjectIndex}].keyBindings[${bindingIndex}].keys[${keyIndex}].publicKey`,
          ),
        };
      });
      return { ...binding, keys };
    });
    return { ...subject, keyBindings };
  });
  return { ...payload, subjects };
}
