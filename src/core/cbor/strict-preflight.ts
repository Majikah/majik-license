import { MajikLicenseInputError, MajikLicenseLimitError, MajikLicenseParseError } from "../errors/index.js";
import { DEFAULT_LICENSE_LIMITS, type LicenseLimits } from "../limits.js";

function byteAt(bytes: Uint8Array, index: number, field: string): number {
  const value = bytes[index];
  if (value === undefined) {
    throw new MajikLicenseParseError(`Truncated CBOR data while reading ${field}`);
  }
  return value;
}

interface CborArgument {
  readonly value: bigint;
  readonly start: number;
  readonly end: number;
}

interface CborItemInfo {
  readonly major: number;
  readonly text?: string;
}

/**
 * Strict RFC 8949 core-deterministic CBOR preflight.
 *
 * This scanner runs before cbor-x decoding so duplicate map keys, non-shortest
 * encodings, tags, indefinite lengths, floats, non-text map keys, and trailing
 * data are rejected before a general-purpose decoder can normalize them away.
 */
export function assertDeterministicCbor(
  bytes: Uint8Array,
  limits: LicenseLimits = DEFAULT_LICENSE_LIMITS,
): void {
  if (!(bytes instanceof Uint8Array)) {
    throw new MajikLicenseInputError("CBOR input must be Uint8Array");
  }
  if (bytes.byteLength === 0) {
    throw new MajikLicenseParseError("CBOR input must not be empty");
  }
  if (bytes.byteLength > limits.maxDocumentBytes) {
    throw new MajikLicenseLimitError("CBOR input exceeds the configured document-size limit", {
      context: { byteLength: bytes.byteLength, maximum: limits.maxDocumentBytes },
    });
  }

  let offset = 0;
  let remainingNodes = limits.maxNodes;
  const utf8 = new TextDecoder("utf-8", { fatal: true });

  function requireBytes(length: number, field: string): void {
    if (!Number.isSafeInteger(length) || length < 0 || offset + length > bytes.byteLength) {
      throw new MajikLicenseParseError(`Truncated CBOR data while reading ${field}`);
    }
  }

  function readArgument(additional: number, field: string): CborArgument {
    const start = offset;
    if (additional < 24) {
      return { value: BigInt(additional), start, end: offset };
    }
    if (additional === 31) {
      throw new MajikLicenseParseError("Indefinite-length CBOR items are not permitted");
    }
    if (additional < 24 || additional > 27) {
      throw new MajikLicenseParseError(`Reserved CBOR additional-information value in ${field}`);
    }

    const width = additional === 24 ? 1 : additional === 25 ? 2 : additional === 26 ? 4 : 8;
    requireBytes(width, field);
    let value = 0n;
    for (let index = 0; index < width; index += 1) {
      value = (value << 8n) | BigInt(byteAt(bytes, offset++, field));
    }

    const minimum = width === 1 ? 24n
      : width === 2 ? 256n
      : width === 4 ? 65_536n
      : 4_294_967_296n;
    if (value < minimum) {
      throw new MajikLicenseParseError(`Non-preferred CBOR integer/length encoding in ${field}`);
    }
    return { value, start, end: offset };
  }

  function toSafeLength(value: bigint, field: string): number {
    if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new MajikLicenseLimitError(`${field} exceeds the safe supported range`);
    }
    return Number(value);
  }

  function compareEncodedKeys(leftStart: number, leftEnd: number, rightStart: number, rightEnd: number): number {
    const leftLength = leftEnd - leftStart;
    const rightLength = rightEnd - rightStart;
    const commonLength = Math.min(leftLength, rightLength);
    for (let index = 0; index < commonLength; index += 1) {
      const difference = byteAt(bytes, leftStart + index, "left encoded map key") -
        byteAt(bytes, rightStart + index, "right encoded map key");
      if (difference !== 0) return difference;
    }
    return leftLength - rightLength;
  }

  function scanItem(depth: number): CborItemInfo {
    if (depth > limits.maxNestingDepth) {
      throw new MajikLicenseLimitError("CBOR input exceeds the configured nesting-depth limit", {
        context: { maximumDepth: limits.maxNestingDepth },
      });
    }
    remainingNodes -= 1;
    if (remainingNodes < 0) {
      throw new MajikLicenseLimitError("CBOR input exceeds the configured aggregate node limit", {
        context: { maximumNodes: limits.maxNodes },
      });
    }

    requireBytes(1, "item header");
    const initial = byteAt(bytes, offset++, "item header");
    const major = initial >>> 5;
    const additional = initial & 0x1f;

    if (major === 7) {
      if (additional === 20 || additional === 21 || additional === 22) {
        return { major };
      }
      if (additional === 31) {
        throw new MajikLicenseParseError("Indefinite-length CBOR break/simple values are not permitted");
      }
      throw new MajikLicenseParseError("CBOR floating-point, undefined, and unassigned simple values are not permitted");
    }

    if (major === 6) {
      throw new MajikLicenseParseError("CBOR tags are not permitted by MJKLIC V1");
    }

    const argument = readArgument(additional, "item argument").value;

    if (major === 0 || major === 1) {
      const maximumArgument = major === 0
        ? BigInt(Number.MAX_SAFE_INTEGER)
        : BigInt(Number.MAX_SAFE_INTEGER) - 1n;
      if (argument > maximumArgument) {
        throw new MajikLicenseLimitError("CBOR integer exceeds the safe-integer range");
      }
      return { major };
    }

    if (major === 2 || major === 3) {
      const length = toSafeLength(argument, major === 2 ? "CBOR byte string" : "CBOR text string");
      if (major === 3 && length > limits.maxMetadataStringBytes) {
        throw new MajikLicenseLimitError("CBOR text string exceeds the configured metadata string limit", {
          context: { byteLength: length, maximum: limits.maxMetadataStringBytes },
        });
      }
      requireBytes(length, major === 2 ? "byte string" : "text string");
      const start = offset;
      offset += length;
      if (major === 2) return { major };
      try {
        return { major, text: utf8.decode(bytes.subarray(start, offset)) };
      } catch (error) {
        throw new MajikLicenseParseError("CBOR text string is not valid UTF-8", { cause: error });
      }
    }

    if (major === 4) {
      const length = toSafeLength(argument, "CBOR array length");
      if (length > remainingNodes) {
        throw new MajikLicenseLimitError("CBOR array exceeds the configured aggregate node limit");
      }
      for (let index = 0; index < length; index += 1) scanItem(depth + 1);
      return { major };
    }

    if (major === 5) {
      const length = toSafeLength(argument, "CBOR map length");
      if (length * 2 > remainingNodes) {
        throw new MajikLicenseLimitError("CBOR map exceeds the configured aggregate node limit");
      }
      const seen = new Set<string>();
      let previousStart = -1;
      let previousEnd = -1;
      for (let index = 0; index < length; index += 1) {
        const keyStart = offset;
        const key = scanItem(depth + 1);
        const keyEnd = offset;
        if (key.major !== 3 || key.text === undefined) {
          throw new MajikLicenseParseError("MJKLIC CBOR map keys must all be text strings");
        }
        if (seen.has(key.text)) {
          throw new MajikLicenseParseError("Duplicate CBOR map key detected");
        }
        seen.add(key.text);
        if (previousStart >= 0 && compareEncodedKeys(previousStart, previousEnd, keyStart, keyEnd) >= 0) {
          throw new MajikLicenseParseError("CBOR map keys are not in RFC 8949 core-deterministic bytewise order");
        }
        previousStart = keyStart;
        previousEnd = keyEnd;
        scanItem(depth + 1);
      }
      return { major };
    }

    throw new MajikLicenseParseError("Unsupported CBOR major type");
  }

  scanItem(0);
  if (offset !== bytes.byteLength) {
    throw new MajikLicenseParseError("CBOR input must contain exactly one data item with no trailing bytes");
  }
}

function assertWellFormedUnicode(value: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new MajikLicenseInputError("CBOR text map keys must contain well-formed Unicode");
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new MajikLicenseInputError("CBOR text map keys must contain well-formed Unicode");
    }
  }
}

/** Encode a text map key using its preferred deterministic CBOR representation. */
export function encodeDeterministicTextKey(value: string): Uint8Array {
  assertWellFormedUnicode(value);
  const body = new TextEncoder().encode(value);
  const length = body.byteLength;
  let header: number[];
  if (length < 24) {
    header = [0x60 | length];
  } else if (length <= 0xff) {
    header = [0x78, length];
  } else if (length <= 0xffff) {
    header = [0x79, (length >>> 8) & 0xff, length & 0xff];
  } else if (length <= 0xffffffff) {
    header = [0x7a, (length >>> 24) & 0xff, (length >>> 16) & 0xff, (length >>> 8) & 0xff, length & 0xff];
  } else {
    throw new MajikLicenseLimitError("CBOR map key is too long");
  }
  const result = new Uint8Array(header.length + body.length);
  result.set(header, 0);
  result.set(body, header.length);
  return result;
}

/** RFC 8949 core-deterministic ordering for encoded text keys. */
export function compareDeterministicTextKeys(left: string, right: string): number {
  const a = encodeDeterministicTextKey(left);
  const b = encodeDeterministicTextKey(right);
  const commonLength = Math.min(a.byteLength, b.byteLength);
  for (let index = 0; index < commonLength; index += 1) {
    const difference = byteAt(a, index, "left deterministic text key") -
      byteAt(b, index, "right deterministic text key");
    if (difference !== 0) return difference;
  }
  return a.byteLength - b.byteLength;
}
