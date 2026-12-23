import { MajikLicenseInputError, MajikLicenseLimitError } from "../errors/index.js";
import type { JsonObject, JsonValue } from "../types/common.js";

/** Plain string-keyed record shape accepted at validated input boundaries. */
export type DataRecord = Record<string, unknown>;

/** Check whether an untrusted value is a plain object without inherited enumerable properties. */
export function isPlainRecord(value: unknown): value is DataRecord {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const prototype: object | null = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return false;
  for (const key in value) {
    if (!Object.hasOwn(value, key)) return false;
  }
  return true;
}

/** Require a plain record and reject arrays, class instances, and inherited properties. */
export function assertPlainRecord(value: unknown, field: string): DataRecord {
  if (!isPlainRecord(value)) {
    throw new MajikLicenseInputError(`${field} must be a plain object without inherited properties`, {
      context: { field },
    });
  }
  return value;
}

/** Require every own property to be an enumerable data property and reject keys outside the allowlist. */
export function assertExactKeys(
  value: DataRecord,
  allowed: readonly string[],
  field: string,
): void {
  const allowedSet = new Set(allowed);
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string") {
      throw new MajikLicenseInputError(`${field} must not contain symbol keys`, { context: { field } });
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !("value" in descriptor) || descriptor.get || descriptor.set) {
      throw new MajikLicenseInputError(`${field} must contain enumerable data properties only`, { context: { field, key } });
    }
    if (!allowedSet.has(key)) {
      throw new MajikLicenseInputError(`${field} contains unsupported field(s)`, {
        context: { field, unexpected: key.slice(0, 128) },
      });
    }
  }
}

/** Require a non-empty trimmed string whose UTF-8 representation is within the supplied byte limit. */
export function assertString(value: unknown, field: string, maximumLength: number): asserts value is string {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.trim() !== value ||
    new TextEncoder().encode(value).byteLength > maximumLength
  ) {
    throw new MajikLicenseInputError(`${field} must be a non-empty bounded string`, {
      context: { field, maximumLength },
    });
  }
}

/** Require a standard dense array with only enumerable data entries and bounded length. */
export function assertDenseArray<T>(
  value: unknown,
  field: string,
  maximumLength: number,
  minimumLength = 0,
): asserts value is T[] {
  if (!Array.isArray(value) || value.length < minimumLength || value.length > maximumLength) {
    throw new MajikLicenseLimitError(`${field} must contain between ${minimumLength} and ${maximumLength} entries`, {
      context: { field, minimumLength, maximumLength },
    });
  }
  if (Object.getPrototypeOf(value) !== Array.prototype) {
    throw new MajikLicenseInputError(`${field} must use the standard array prototype`, {
      context: { field },
    });
  }
  for (const key of Reflect.ownKeys(value)) {
    if (key === "length") continue;
    if (typeof key !== "string" || !/^(0|[1-9][0-9]*)$/.test(key)) {
      throw new MajikLicenseInputError(`${field} must not contain custom or symbol properties`, {
        context: { field },
      });
    }
    const index = Number(key);
    if (!Number.isSafeInteger(index) || index >= value.length) {
      throw new MajikLicenseInputError(`${field} contains an invalid array index`, {
        context: { field, index },
      });
    }
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    if (!descriptor || !descriptor.enumerable || !("value" in descriptor) || descriptor.get || descriptor.set) {
      throw new MajikLicenseInputError(`${field} must contain enumerable data entries only`, {
        context: { field, index },
      });
    }
  }
  for (let index = 0; index < value.length; index += 1) {
    if (!Object.hasOwn(value, index)) {
      throw new MajikLicenseInputError(`${field} must be a dense array`, { context: { field, index } });
    }
  }
}


/** Validate and return a bounded string for use in normalized domain objects. */
export function requireString(value: unknown, field: string, maximumLength: number): string {
  assertString(value, field, maximumLength);
  return value;
}

/** Validate and return a canonical UTC timestamp string. */
export function requireCanonicalTimestamp(value: unknown, field: string): string {
  assertCanonicalTimestamp(value, field);
  return value;
}

/** Reject explicit undefined fields in a record before schema-specific parsing. */
export function assertNoUndefinedFields(record: DataRecord, field: string): void {
  for (const key of Object.keys(record)) {
    if (record[key] === undefined) {
      throw new MajikLicenseInputError(`${field}.${key} must not be undefined`, {
        context: { field: `${field}.${key}` },
      });
    }
  }
}

/** Require a canonical ISO 8601 UTC timestamp with no alternate textual representation. */
export function assertCanonicalTimestamp(value: unknown, field: string): asserts value is string {
  if (
    typeof value !== "string" ||
    !Number.isFinite(Date.parse(value)) ||
    new Date(Date.parse(value)).toISOString() !== value
  ) {
    throw new MajikLicenseInputError(`${field} must be a canonical ISO 8601 UTC timestamp`, { context: { field } });
  }
}

/** Clone and freeze JSON data while rejecting cycles, accessors, sparse arrays and non-integer numbers. */
export function cloneAndFreezeJson(
  value: unknown,
  maximumDepth: number,
  field = "value",
  ancestors = new WeakSet<object>(),
  depth = 0,
  maximumStringBytes = 16 * 1024,
): JsonValue {
  if (depth > maximumDepth) {
    throw new MajikLicenseLimitError(`${field} exceeds the maximum nesting depth`, { context: { field, maximumDepth } });
  }
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "string") {
    if (new TextEncoder().encode(value).byteLength > maximumStringBytes) {
      throw new MajikLicenseLimitError(`${field} string exceeds the configured byte limit`, { context: { field, maximumStringBytes } });
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new MajikLicenseInputError(`${field} numbers must be finite safe integers`, { context: { field } });
    }
    return value;
  }
  if (typeof value !== "object") {
    throw new MajikLicenseInputError(`${field} contains a non-JSON value`, { context: { field } });
  }
  if (ancestors.has(value)) {
    throw new MajikLicenseInputError(`${field} contains a circular reference`, { context: { field } });
  }

  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      assertDenseArray(value, field, value.length);
      const result: JsonValue[] = [];
      for (let index = 0; index < value.length; index += 1) {
        result.push(cloneAndFreezeJson(value[index], maximumDepth, `${field}[${index}]`, ancestors, depth + 1, maximumStringBytes));
      }
      return Object.freeze(result);
    }

    const record = assertPlainRecord(value, field);
    const result: Record<string, JsonValue> = Object.create(null);
    for (const key of Reflect.ownKeys(record)) {
      if (typeof key !== "string") throw new MajikLicenseInputError(`${field} must not contain symbol keys`);
      if (key === "__proto__" || key === "prototype" || key === "constructor") {
        throw new MajikLicenseInputError(`${field} contains a forbidden property name`, { context: { field } });
      }
      const descriptor = Object.getOwnPropertyDescriptor(record, key);
      if (!descriptor || !descriptor.enumerable || !("value" in descriptor) || descriptor.get || descriptor.set) {
        throw new MajikLicenseInputError(`${field} must not contain accessors or non-enumerable properties`, { context: { field, key } });
      }
      result[key] = cloneAndFreezeJson(descriptor.value, maximumDepth, `${field}.${key}`, ancestors, depth + 1, maximumStringBytes);
    }
    return Object.freeze(result);
  } finally {
    ancestors.delete(value);
  }
}

/** Type guard for a non-array JSON object produced by validated JSON cloning. */
export function isJsonObjectValue(value: JsonValue): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Clone an untrusted plain object into an immutable JSON object with no retained caller references. */
export function cloneAndFreezeJsonObject(
  value: unknown,
  maximumDepth: number,
  field = "value",
  maximumStringBytes = 16 * 1024,
): JsonObject {
  assertPlainRecord(value, field);
  const cloned = cloneAndFreezeJson(value, maximumDepth, field, new WeakSet<object>(), 0, maximumStringBytes);
  if (!isJsonObjectValue(cloned)) {
    throw new MajikLicenseInputError(`${field} must be a JSON object`, { context: { field } });
  }
  return cloned;
}
