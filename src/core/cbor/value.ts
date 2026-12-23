import { MajikLicenseInputError, MajikLicenseLimitError } from "../errors/index.js";
import { DEFAULT_LICENSE_LIMITS } from "../limits.js";
import type { CborValue } from "./types.js";

/**
 * Copy a value returned by an external SDK into the local CBOR data model.
 * The adapter boundary accepts unknown and only returns values that have
 * passed explicit shape, prototype, depth, node, and scalar checks.
 */
export function toCborValue(input: unknown, field = "value"): CborValue {
  const ancestors = new WeakSet<object>();
  let nodes = 0;

  const visit = (value: unknown, path: string, depth: number): CborValue => {
    if (depth > DEFAULT_LICENSE_LIMITS.maxNestingDepth) {
      throw new MajikLicenseLimitError(`${path} exceeds the maximum CBOR nesting depth`);
    }
    nodes += 1;
    if (nodes > DEFAULT_LICENSE_LIMITS.maxNodes) {
      throw new MajikLicenseLimitError("CBOR value exceeds the aggregate node limit");
    }

    if (value === null || typeof value === "boolean") return value;
    if (typeof value === "string") {
      if (new TextEncoder().encode(value).byteLength > DEFAULT_LICENSE_LIMITS.maxMetadataStringBytes) {
        throw new MajikLicenseLimitError(`${path} exceeds the CBOR string byte limit`);
      }
      return value;
    }
    if (typeof value === "number") {
      if (!Number.isSafeInteger(value)) {
        throw new MajikLicenseInputError(`${path} must be a finite safe integer`);
      }
      return Object.is(value, -0) ? 0 : value;
    }
    if (value instanceof Uint8Array) {
      if (value.byteLength > DEFAULT_LICENSE_LIMITS.maxDocumentBytes) {
        throw new MajikLicenseLimitError(`${path} exceeds the CBOR byte-string size limit`);
      }
      return Uint8Array.from(value);
    }
    if (typeof value !== "object" || value === null) {
      throw new MajikLicenseInputError(`${path} contains a value unsupported by the CBOR data model`);
    }
    if (ancestors.has(value)) {
      throw new MajikLicenseInputError(`${path} contains a circular reference`);
    }

    ancestors.add(value);
    try {
      if (Array.isArray(value)) {
        const items: readonly unknown[] = value;
        if (Object.getPrototypeOf(value) !== Array.prototype) {
          throw new MajikLicenseInputError(`${path} must use the standard array prototype`);
        }
        for (const key of Reflect.ownKeys(value)) {
          if (key === "length") continue;
          if (typeof key !== "string" || !/^(0|[1-9][0-9]*)$/.test(key)) {
            throw new MajikLicenseInputError(`${path} must not contain custom or symbol array properties`);
          }
          const descriptor = Object.getOwnPropertyDescriptor(value, key);
          if (!descriptor || !descriptor.enumerable || !("value" in descriptor)) {
            throw new MajikLicenseInputError(`${path} must contain enumerable array data entries only`);
          }
        }
        const result: CborValue[] = [];
        for (let index = 0; index < items.length; index += 1) {
          if (!Object.hasOwn(value, index)) {
            throw new MajikLicenseInputError(`${path} must not be a sparse array`);
          }
          result.push(visit(items[index], `${path}[${index}]`, depth + 1));
        }
        return result;
      }

      if (value instanceof Map) {
        const map: ReadonlyMap<unknown, unknown> = value;
        const result = new Map<string, CborValue>();
        for (const [key, item] of map.entries()) {
          if (typeof key !== "string") {
            throw new MajikLicenseInputError(`${path} map keys must be strings`);
          }
          if (new TextEncoder().encode(key).byteLength > DEFAULT_LICENSE_LIMITS.maxMetadataStringBytes) {
            throw new MajikLicenseLimitError(`${path} map key exceeds the CBOR string byte limit`);
          }
          if (result.has(key)) {
            throw new MajikLicenseInputError(`${path} contains a duplicate map key`);
          }
          result.set(key, visit(item, `${path}.${key}`, depth + 1));
        }
        return result;
      }

      const prototype: object | null = Object.getPrototypeOf(value);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new MajikLicenseInputError(`${path} must be a plain object`);
      }
      const result: Record<string, CborValue> = {};
      for (const key of Reflect.ownKeys(value)) {
        if (typeof key !== "string") {
          throw new MajikLicenseInputError(`${path} must not contain symbol keys`);
        }
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        if (!descriptor || !descriptor.enumerable || !("value" in descriptor) || descriptor.get || descriptor.set) {
          throw new MajikLicenseInputError(`${path} must contain enumerable data properties only`);
        }
        if (key === "__proto__" || key === "prototype" || key === "constructor") {
          throw new MajikLicenseInputError(`${path} contains a prototype-sensitive key`);
        }
        if (new TextEncoder().encode(key).byteLength > DEFAULT_LICENSE_LIMITS.maxMetadataStringBytes) {
          throw new MajikLicenseLimitError(`${path} map key exceeds the CBOR string byte limit`);
        }
        result[key] = visit(descriptor.value, `${path}.${key}`, depth + 1);
      }
      return result;
    } finally {
      ancestors.delete(value);
    }
  };

  return visit(input, field, 0);
}
