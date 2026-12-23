import { MajikLicenseInputError } from "../errors/index.js";
import { assertPlainRecord } from "../validation/guards.js";

/**
 * Produce deterministic JSON-like text by sorting object keys recursively.
 * This is for stable comparisons only; signed payloads must use their
 * protocol-defined canonical encoding (deterministic CBOR for MJKLIC V1).
 */
export function stableStringify(value: unknown): string {
  const ancestors = new WeakSet<object>();

  const serialize = (current: unknown, field: string): string => {
    if (current === null || typeof current !== "object") {
      const encoded = JSON.stringify(current);
      return encoded === undefined ? "undefined" : encoded;
    }

    if (ancestors.has(current)) {
      throw new MajikLicenseInputError(`${field} contains a circular reference`);
    }

    ancestors.add(current);
    try {
      if (Array.isArray(current)) {
        return `[${current.map((item, index) => serialize(item, `${field}[${index}]`)).join(",")}]`;
      }
      const record = assertPlainRecord(current, field);
      return `{${Object.keys(record).sort().map((key) =>
        `${JSON.stringify(key)}:${serialize(record[key], `${field}.${key}`)}`,
      ).join(",")}}`;
    } finally {
      ancestors.delete(current);
    }
  };

  return serialize(value, "value");
}
