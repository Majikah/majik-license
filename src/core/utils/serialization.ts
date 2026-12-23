import { MajikLicenseInputError } from "../errors/index.js";
import { assertDenseArray, assertExactKeys, assertPlainRecord } from "../validation/guards.js";

/**
 * Produce deterministic JSON text by sorting object keys recursively.
 * This is for stable comparisons only; signed payloads must use their
 * protocol-defined canonical encoding (deterministic CBOR for MJKLIC V1).
 *
 * Only JSON-compatible data is accepted. Undefined values, sparse arrays,
 * accessors, exotic objects and non-safe-integer numbers are rejected.
 */
export function stableStringify(value: unknown): string {
  const ancestors = new WeakSet<object>();

  const serialize = (current: unknown, field: string): string => {
    if (current === null) return "null";
    if (typeof current === "string" || typeof current === "boolean") {
      return JSON.stringify(current);
    }
    if (typeof current === "number") {
      if (!Number.isSafeInteger(current)) {
        throw new MajikLicenseInputError(`${field} must be a finite safe integer`);
      }
      return JSON.stringify(current);
    }
    if (typeof current !== "object") {
      throw new MajikLicenseInputError(`${field} is not JSON-compatible`);
    }
    if (ancestors.has(current)) {
      throw new MajikLicenseInputError(`${field} contains a circular reference`);
    }

    ancestors.add(current);
    try {
      if (Array.isArray(current)) {
        assertDenseArray<unknown>(current, field, current.length);
        return `[${current.map((item, index) => serialize(item, `${field}[${index}]`)).join(",")}]`;
      }

      const record = assertPlainRecord(current, field);
      const keys = Object.keys(record);
      assertExactKeys(record, keys, field);
      return `{${keys.sort().map((key) =>
        `${JSON.stringify(key)}:${serialize(record[key], `${field}.${key}`)}`,
      ).join(",")}}`;
    } finally {
      ancestors.delete(current);
    }
  };

  return serialize(value, "value");
}
