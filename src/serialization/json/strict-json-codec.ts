import { MajikLicenseConfigurationError, MajikLicenseInputError, MajikLicenseLimitError, MajikLicenseParseError } from "../../core/errors/index.js";
import { resolveLicenseLimits, type LicenseLimits } from "../../core/limits.js";
import { cloneAndFreezeJson, isJsonObjectValue } from "../../core/validation/guards.js";
import type { JsonValue } from "../../core/types/common.js";
import type { StrictJsonCodec, StrictJsonDecodeOptions } from "./types.js";

function assertWellFormedUnicode(value: string, field: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new MajikLicenseInputError(`${field} contains an unpaired UTF-16 surrogate`);
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new MajikLicenseInputError(`${field} contains an unpaired UTF-16 surrogate`);
    }
  }
}

function effectiveLimits(configured: LicenseLimits, requested: LicenseLimits): LicenseLimits {
  const result: { -readonly [K in keyof LicenseLimits]?: LicenseLimits[K] } = {};
  for (const key of Object.keys(configured) as Array<keyof LicenseLimits>) {
    result[key] = Math.min(configured[key], requested[key]);
  }
  return resolveLicenseLimits(result);
}

function isJsonArrayValue(value: JsonValue): value is readonly JsonValue[] {
  return Array.isArray(value);
}

function assertNormalizedJsonUnicode(value: JsonValue, field = "value"): void {
  if (typeof value === "string") {
    assertWellFormedUnicode(value, field);
    return;
  }
  if (value === null || typeof value !== "object") return;
  if (isJsonArrayValue(value)) {
    value.forEach((item, index) => assertNormalizedJsonUnicode(item, `${field}[${index}]`));
    return;
  }
  if (!isJsonObjectValue(value)) return;
  for (const key of Object.keys(value)) {
    assertWellFormedUnicode(key, `${field} key`);
    assertNormalizedJsonUnicode(value[key], `${field}.${key}`);
  }
}

class StrictJsonParser {
  readonly #text: string;
  readonly #limits: LicenseLimits;
  #offset = 0;
  #nodes = 0;

  constructor(text: string, limits: LicenseLimits) {
    this.#text = text;
    this.#limits = limits;
  }

  parse(): unknown {
    this.#skipWhitespace();
    const value = this.#readValue(0);
    this.#skipWhitespace();
    if (this.#offset !== this.#text.length) {
      throw new MajikLicenseParseError("JSON input contains trailing data");
    }
    return value;
  }

  #fail(message: string): never {
    throw new MajikLicenseParseError(`${message} at JSON character ${this.#offset}`);
  }

  #skipWhitespace(): void {
    while (this.#offset < this.#text.length) {
      const code = this.#text.charCodeAt(this.#offset);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        this.#offset += 1;
      } else {
        break;
      }
    }
  }

  #countNode(depth: number): void {
    if (depth > this.#limits.maxNestingDepth) {
      throw new MajikLicenseLimitError("JSON input exceeds the configured nesting-depth limit", {
        context: { maximumDepth: this.#limits.maxNestingDepth },
      });
    }
    this.#nodes += 1;
    if (this.#nodes > this.#limits.maxNodes) {
      throw new MajikLicenseLimitError("JSON input exceeds the configured aggregate node limit", {
        context: { maximumNodes: this.#limits.maxNodes },
      });
    }
  }

  #readValue(depth: number): unknown {
    this.#countNode(depth);
    this.#skipWhitespace();
    const character = this.#text[this.#offset];
    if (character === "{") return this.#readObject(depth);
    if (character === "[") return this.#readArray(depth);
    if (character === '"') return this.#readString("JSON string");
    if (character === "t") return this.#readLiteral("true", true);
    if (character === "f") return this.#readLiteral("false", false);
    if (character === "n") return this.#readLiteral("null", null);
    if (character === "-" || (character !== undefined && character >= "0" && character <= "9")) {
      return this.#readNumber();
    }
    return this.#fail("Expected a JSON value");
  }

  #readLiteral<T>(literal: string, value: T): T {
    if (this.#text.slice(this.#offset, this.#offset + literal.length) !== literal) {
      return this.#fail(`Invalid JSON literal; expected ${literal}`);
    }
    this.#offset += literal.length;
    return value;
  }

  #readString(field: string): string {
    const start = this.#offset;
    if (this.#text[this.#offset] !== '"') return this.#fail("Expected a quoted JSON string");
    this.#offset += 1;
    let closed = false;

    while (this.#offset < this.#text.length) {
      const code = this.#text.charCodeAt(this.#offset);
      if (code === 0x22) {
        this.#offset += 1;
        closed = true;
        break;
      }
      if (code < 0x20) return this.#fail("Unescaped control character in JSON string");
      if (code === 0x5c) {
        this.#offset += 1;
        const escape = this.#text[this.#offset];
        if (escape === undefined) return this.#fail("Incomplete JSON string escape");
        if (escape === "u") {
          const hex = this.#text.slice(this.#offset + 1, this.#offset + 5);
          if (hex.length !== 4 || !/^[0-9a-fA-F]{4}$/.test(hex)) {
            return this.#fail("Invalid JSON Unicode escape");
          }
          this.#offset += 5;
          continue;
        }
        if (!['"', "\\", "/", "b", "f", "n", "r", "t"].includes(escape)) {
          return this.#fail("Invalid JSON string escape");
        }
        this.#offset += 1;
        continue;
      }
      this.#offset += 1;
    }

    if (!closed) return this.#fail("Unterminated JSON string");
    let decoded: unknown;
    try {
      decoded = JSON.parse(this.#text.slice(start, this.#offset)) as unknown;
    } catch (error) {
      throw new MajikLicenseParseError("Malformed JSON string", { cause: error });
    }
    if (typeof decoded !== "string") return this.#fail("JSON string did not decode to text");
    assertWellFormedUnicode(decoded, field);
    const byteLength = new TextEncoder().encode(decoded).byteLength;
    if (byteLength > this.#limits.maxMetadataStringBytes) {
      throw new MajikLicenseLimitError(`${field} exceeds the configured string byte limit (UTF-8)`, {
        context: { byteLength, maximum: this.#limits.maxMetadataStringBytes },
      });
    }
    return decoded;
  }

  #readNumber(): number {
    const matcher = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
    matcher.lastIndex = this.#offset;
    const match = matcher.exec(this.#text);
    if (!match) return this.#fail("Malformed JSON number");
    this.#offset = matcher.lastIndex;
    const value = Number(match[0]);
    if (!Number.isSafeInteger(value)) {
      throw new MajikLicenseInputError("MJKLIC JSON numbers must decode to finite safe integers");
    }
    // JSON permits -0; the normalized integer-only data model has one zero.
    return Object.is(value, -0) ? 0 : value;
  }

  #readArray(depth: number): unknown[] {
    this.#offset += 1; // [
    this.#skipWhitespace();
    const result: unknown[] = [];
    if (this.#text[this.#offset] === "]") {
      this.#offset += 1;
      return result;
    }
    while (true) {
      result.push(this.#readValue(depth + 1));
      this.#skipWhitespace();
      const separator = this.#text[this.#offset];
      if (separator === "]") {
        this.#offset += 1;
        return result;
      }
      if (separator !== ",") return this.#fail("Expected ',' or ']' in JSON array");
      this.#offset += 1;
      this.#skipWhitespace();
    }
  }

  #readObject(depth: number): Record<string, unknown> {
    this.#offset += 1; // {
    this.#skipWhitespace();
    const result: Record<string, unknown> = Object.create(null);
    const seen = new Set<string>();
    if (this.#text[this.#offset] === "}") {
      this.#offset += 1;
      return result;
    }
    while (true) {
      if (this.#text[this.#offset] !== '"') return this.#fail("Expected a quoted object key");
      this.#countNode(depth + 1);
      const key = this.#readString("JSON object key");
      if (seen.has(key)) {
        throw new MajikLicenseParseError("JSON object contains a duplicate key", {
          context: { key: key.slice(0, 128) },
        });
      }
      if (key === "__proto__" || key === "prototype" || key === "constructor") {
        throw new MajikLicenseInputError("JSON object contains a prototype-sensitive key", {
          context: { key },
        });
      }
      seen.add(key);
      this.#skipWhitespace();
      if (this.#text[this.#offset] !== ":") return this.#fail("Expected ':' after JSON object key");
      this.#offset += 1;
      result[key] = this.#readValue(depth + 1);
      this.#skipWhitespace();
      const separator = this.#text[this.#offset];
      if (separator === "}") {
        this.#offset += 1;
        return result;
      }
      if (separator !== ",") return this.#fail("Expected ',' or '}' in JSON object");
      this.#offset += 1;
      this.#skipWhitespace();
    }
  }
}

/**
 * Duplicate-key-aware JSON codec for secondary MJKLIC interchange.
 * The parser is independent of JSON.parse's object construction, so repeated
 * keys are rejected before values can overwrite one another.
 */
export class StrictJsonCodecV1 implements StrictJsonCodec {
  readonly #limits: LicenseLimits;

  /** Create the strict JSON codec with optional limits that cannot exceed protocol hard ceilings. */
  constructor(limits: Partial<LicenseLimits> = {}) {
    this.#limits = resolveLicenseLimits(limits);
  }

  /** Decode JSON text while rejecting duplicate keys, prototype-sensitive keys, malformed values, and oversized input. */
  decode(text: string, options: StrictJsonDecodeOptions): unknown {
    if (typeof text !== "string") {
      throw new MajikLicenseParseError("JSON input must be a string");
    }
    const limits = effectiveLimits(this.#limits, resolveLicenseLimits(options?.limits ?? this.#limits));
    if (options?.rejectDuplicateObjectKeys !== true || options?.rejectPrototypeSensitiveKeys !== true) {
      throw new MajikLicenseConfigurationError("MJKLIC strict JSON decoding requires duplicate-key and prototype-key rejection");
    }
    const byteLength = new TextEncoder().encode(text).byteLength;
    if (byteLength === 0) throw new MajikLicenseParseError("JSON input must not be empty");
    if (byteLength > limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("JSON input exceeds the configured document-size limit", {
        context: { byteLength, maximum: limits.maxDocumentBytes },
      });
    }
    return new StrictJsonParser(text, limits).parse();
  }

  /** Serialize a supported JSON value after cloning and validating the complete structure. */
  encode(value: unknown): string {
    const normalized = cloneAndFreezeJson(
      value,
      this.#limits.maxNestingDepth,
      "value",
      new WeakSet<object>(),
      0,
      this.#limits.maxMetadataStringBytes,
    );
    assertNormalizedJsonUnicode(normalized);
    const text = JSON.stringify(normalized);
    if (typeof text !== "string") {
      throw new MajikLicenseInputError("JSON codec could not serialize the supplied value");
    }
    const byteLength = new TextEncoder().encode(text).byteLength;
    if (byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("Encoded JSON exceeds the configured document-size limit", {
        context: { byteLength, maximum: this.#limits.maxDocumentBytes },
      });
    }
    return text;
  }
}
