import { MajikLicenseParseError } from "../../core/errors/index.js";
import { assertPlainRecord } from "../../core/validation/guards.js";
import { decodeBase64Url, encodeBase64Url } from "../../core/utils/encoding.js";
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
  return decodeBase64Url(value, field);
}

function base64UrlFromBytes(value: unknown, field: string): string {
  if (!(value instanceof Uint8Array)) {
    throw new MajikLicenseParseError(`${field} must be a CBOR byte string`);
  }
  return encodeBase64Url(value);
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
