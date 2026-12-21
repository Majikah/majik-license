import { MajikLicenseInputError, MajikLicenseLimitError } from "../errors/index.js";
import type { JsonValue } from "../types/common.js";

export type DataRecord = Record<string, unknown>;

export function isPlainRecord(value: unknown): value is DataRecord {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

export function assertPlainRecord(value: unknown, field: string): DataRecord {
  if (!isPlainRecord(value)) {
    throw new MajikLicenseInputError(`${field} must be a plain object`, {
      context: { field },
    });
  }
  return value;
}

export function assertExactKeys(
  value: DataRecord,
  allowed: readonly string[],
  field: string,
): void {
  const allowedSet = new Set(allowed);
  const unexpected = Object.keys(value).filter((key) => !allowedSet.has(key));
  if (unexpected.length > 0) {
    throw new MajikLicenseInputError(`${field} contains unsupported field(s)`, {
      context: { field, unexpected: unexpected.join(",").slice(0, 256) },
    });
  }
}

export function assertString(
  value: unknown,
  field: string,
  maximumLength: number,
): asserts value is string {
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
  for (let index = 0; index < value.length; index += 1) {
    if (!Object.hasOwn(value, index)) {
      throw new MajikLicenseInputError(`${field} must be a dense array`, {
        context: { field, index },
      });
    }
  }
}

export function assertCanonicalTimestamp(
  value: unknown,
  field: string,
): asserts value is string {
  if (
    typeof value !== "string" ||
    !Number.isFinite(Date.parse(value)) ||
    new Date(Date.parse(value)).toISOString() !== value
  ) {
    throw new MajikLicenseInputError(`${field} must be a canonical ISO 8601 UTC timestamp`, {
      context: { field },
    });
  }
}

/** Clone and freeze JSON data while rejecting cycles, accessors, sparse arrays and non-integer numbers. */
export function cloneAndFreezeJson(
  value: unknown,
  maximumDepth: number,
  field = "value",
  ancestors = new WeakSet<object>(),
  depth = 0,
): JsonValue {
  if (depth > maximumDepth) {
    throw new MajikLicenseLimitError(`${field} exceeds the maximum nesting depth`, {
      context: { field, maximumDepth },
    });
  }

  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new MajikLicenseInputError(`${field} numbers must be finite safe integers`, {
        context: { field },
      });
    }
    return value;
  }
  if (typeof value !== "object") {
    throw new MajikLicenseInputError(`${field} contains a non-JSON value`, {
      context: { field },
    });
  }
  if (ancestors.has(value)) {
    throw new MajikLicenseInputError(`${field} contains a circular reference`, {
      context: { field },
    });
  }

  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      const result: JsonValue[] = [];
      for (let index = 0; index < value.length; index += 1) {
        if (!Object.hasOwn(value, index)) {
          throw new MajikLicenseInputError(`${field} must not contain sparse array entries`, {
            context: { field, index },
          });
        }
        result.push(cloneAndFreezeJson(value[index], maximumDepth, `${field}[${index}]`, ancestors, depth + 1));
      }
      return Object.freeze(result);
    }

    const record = assertPlainRecord(value, field);
    if (Object.getOwnPropertySymbols(record).length > 0) {
      throw new MajikLicenseInputError(`${field} must not contain symbol keys`);
    }

    const result: Record<string, JsonValue> = Object.create(null) as Record<string, JsonValue>;
    for (const key of Object.keys(record)) {
      if (key === "__proto__" || key === "prototype" || key === "constructor") {
        throw new MajikLicenseInputError(`${field} contains a forbidden property name`, {
          context: { field },
        });
      }
      const descriptor = Object.getOwnPropertyDescriptor(record, key);
      if (!descriptor || !("value" in descriptor) || descriptor.get || descriptor.set) {
        throw new MajikLicenseInputError(`${field} must not contain accessor properties`, {
          context: { field, key },
        });
      }
      result[key] = cloneAndFreezeJson(descriptor.value, maximumDepth, `${field}.${key}`, ancestors, depth + 1);
    }
    return Object.freeze(result);
  } finally {
    ancestors.delete(value);
  }
}
