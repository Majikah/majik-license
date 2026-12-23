import {
  MajikLicenseInputError,
  MajikLicenseParseError,
} from "../../core/errors/index.js";
import { assertPlainRecord } from "../../core/validation/guards.js";
import type { CborValue } from "../../core/cbor/types.js";
import type { LicensePayloadV1 } from "../../core/types/payload.js";

import { toCborValue } from "../../core/cbor/value.js";
export { toCborValue as toV1CborValue } from "../../core/cbor/value.js";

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
  return btoa(binary).split("+").join("-").split("/").join("_").replace(/=+$/g, "");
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
  return toCborValue({ ...payload, subjects }, "payload");
}

/** Restore schema-defined public-key byte strings; validation owns domain construction. */
export function v1PayloadFromCborWire(input: unknown): unknown {
  const payload = assertPlainRecord(input, "payload");
  if (!Array.isArray(payload.subjects)) {
    throw new MajikLicenseParseError("CBOR payload.subjects must be an array");
  }
  const subjects = payload.subjects.map((subjectInput: unknown, subjectIndex: number) => {
    const subject = assertPlainRecord(subjectInput, `payload.subjects[${subjectIndex}]`);
    if (subject.keyBindings === undefined) return subject;
    if (!Array.isArray(subject.keyBindings)) {
      throw new MajikLicenseParseError(`payload.subjects[${subjectIndex}].keyBindings must be an array`);
    }
    const keyBindings = subject.keyBindings.map((bindingInput: unknown, bindingIndex: number) => {
      const binding = assertPlainRecord(bindingInput, `keyBindings[${bindingIndex}]`);
      if (!Array.isArray(binding.keys)) {
        throw new MajikLicenseParseError(`keyBindings[${bindingIndex}].keys must be an array`);
      }
      const keys = binding.keys.map((keyInput: unknown, keyIndex: number) => {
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
