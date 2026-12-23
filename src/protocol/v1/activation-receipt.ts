import { MajikLicenseInputError, MajikLicenseLimitError } from "../../core/errors/index.js";
import { DEFAULT_LICENSE_LIMITS } from "../../core/limits.js";
import { assertDenseArray, assertString } from "../../core/validation/guards.js";
import type { CborValue, DeterministicCborCodec } from "../../core/cbor/types.js";
import { toCborValue } from "../../core/cbor/value.js";
import { MJKLIC_V1_CBOR_OPTIONS } from "../../core/cbor/types.js";
import type { ActivationReceiptStatementV1 } from "../../core/types/activation.js";

/** Decode canonical unpadded Base64url public-key material for the CBOR wire form. */
function publicKeyBase64UrlToBytes(value: string): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.length > 8192 ||
    !/^[A-Za-z0-9_-]+$/.test(value) ||
    value.length % 4 === 1
  ) {
    throw new MajikLicenseInputError("Activation recipient public key must be canonical unpadded Base64url");
  }
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch (error) {
    throw new MajikLicenseInputError("Activation recipient public key is not valid Base64url", {
      cause: error,
    });
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  let canonical = "";
  for (const byte of bytes) canonical += String.fromCharCode(byte);
  const encoded = btoa(canonical).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  if (encoded !== value) {
    throw new MajikLicenseInputError("Activation recipient public key must use canonical unpadded Base64url");
  }
  return bytes;
}

function freezeCborValue(value: CborValue): CborValue {
  if (value === null || typeof value !== "object" || value instanceof Uint8Array) {
    return value;
  }
  if (Array.isArray(value)) {
    const items: readonly CborValue[] = value;
    for (const item of items) freezeCborValue(item);
    return Object.freeze(value);
  }
  if (value instanceof Map) {
    const items: readonly CborValue[] = Array.from(value.values());
    for (const item of items) freezeCborValue(item);
    return Object.freeze(value);
  }
  const entries: readonly CborValue[] = Object.values(value);
  for (const item of entries) freezeCborValue(item);
  return Object.freeze(value);
}

/**
 * Convert only schema-defined public-key values to CBOR byte strings. The
 * signed statement remains otherwise unchanged, including its array order.
 */
export function activationReceiptStatementToCborWire(
  statement: ActivationReceiptStatementV1,
): CborValue {
  if (!statement || !statement.recipientKeyBinding ||
      !Array.isArray(statement.recipientKeyBinding.keys)) {
    throw new MajikLicenseInputError("Activation receipt statement requires a recipient public-key binding");
  }
  assertDenseArray<ActivationReceiptStatementV1["recipientKeyBinding"]["keys"][number]>(
    statement.recipientKeyBinding.keys,
    "activationReceipt.recipientKeyBinding.keys",
    32,
    1,
  );
  for (const [index, key] of statement.recipientKeyBinding.keys.entries()) {
    assertString(key.publicKey, "activationReceipt.recipientKeyBinding.keys[" + index + "].publicKey", 8192);
  }
  return freezeCborValue(toCborValue({
    ...statement,
    recipientKeyBinding: {
      ...statement.recipientKeyBinding,
      keys: statement.recipientKeyBinding.keys.map((key) => ({
        ...key,
        publicKey: publicKeyBase64UrlToBytes(key.publicKey),
      })),
    },
  }, "activationReceipt"));
}

/** Encode the exact detached V1 activation statement using the normative deterministic-CBOR profile. */
export function encodeActivationReceiptStatementV1(
  cbor: DeterministicCborCodec,
  statement: ActivationReceiptStatementV1,
): Uint8Array {
  if (!cbor || typeof cbor.encode !== "function") {
    throw new MajikLicenseInputError("Activation receipt canonicalization requires a deterministic-CBOR codec");
  }
  const bytes = cbor.encode(
    activationReceiptStatementToCborWire(statement),
    MJKLIC_V1_CBOR_OPTIONS,
  );
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw new MajikLicenseInputError("Activation receipt canonical encoder returned empty or invalid bytes");
  }
  if (bytes.byteLength > DEFAULT_LICENSE_LIMITS.maxPayloadBytes) {
    throw new MajikLicenseLimitError("Canonical activation receipt statement exceeds the configured payload-size limit");
  }
  return bytes.slice();
}
