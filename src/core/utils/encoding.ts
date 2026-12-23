import { MajikLicenseInputError } from "../errors/index.js";

/** Encode bytes as standard padded Base64. */
export function encodeBase64(bytes: Uint8Array): string {
  if (!(bytes instanceof Uint8Array)) {
    throw new MajikLicenseInputError("Base64 encoding input must be Uint8Array");
  }
  return encodeBase64(bytes);
}

/** Encode bytes as canonical unpadded Base64url. */
export function encodeBase64Url(bytes: Uint8Array): string {
  return encodeBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/** Decode a canonical, unpadded Base64url value. */
export function decodeBase64Url(value: unknown, field = "value"): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    !/^[A-Za-z0-9_-]+$/.test(value) ||
    value.length % 4 === 1
  ) {
    throw new MajikLicenseInputError(`${field} must be canonical unpadded Base64url`);
  }

  const padded = value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  let binary: string;
  try {
    binary = atob(padded);
  } catch (error) {
    throw new MajikLicenseInputError(`${field} is not valid Base64url`, { cause: error });
  }

  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (encodeBase64Url(bytes) !== value) {
    throw new MajikLicenseInputError(`${field} must use canonical unpadded Base64url`);
  }
  return bytes;
}

/** Decode canonical Base64url into standard padded Base64. */
export function decodeBase64UrlToBase64(value: unknown, field = "value"): string {
  const bytes = decodeBase64Url(value, field);
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
