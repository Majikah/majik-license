/** JSON-compatible values permitted in public metadata and extensions. */
export type JsonPrimitive = string | number | boolean | null;
/** A recursively nested JSON-compatible value supported by the SDK. */
export type JsonValue =
  | JsonPrimitive
  | readonly JsonValue[]
  | { readonly [key: string]: JsonValue };
/** A JSON object containing only supported JSON values. */
export type JsonObject = { readonly [key: string]: JsonValue };

/** A value that may be returned directly or through a Promise. */
export type MaybePromise<T> = T | Promise<T>;
/** String containing a canonical ISO 8601 date-time used by the protocol. */
export type IsoDateTime = string;
/** URL-safe Base64 text used for binary values represented in JSON documents. */
export type Base64Url = string;
/** Stable identifier for one license grant. */
export type LicenseId = string;
/** Stable identifier for a license publisher or issuing authority. */
export type IssuerId = string;
/** Identifier for one recipient in the publisher's authenticated identity system. */
export type SubjectId = string;
/** Stable identifier for an application, product, or service allowed to use a license. */
export type AudienceId = string;
/** Stable name for a capability or right granted by a license. */
export type EntitlementName = string;
/** Publisher-assigned identifier for a public signing key. */
export type KeyId = string;
/** Fingerprint identifying a public-key set or subject/device key binding. */
export type KeyFingerprint = string;
/** Version number selecting the license protocol's processing and security rules. */
export type ProtocolVersion = number;
/** Version number selecting the signed payload data structure. */
export type PayloadSchemaVersion = number;
/** Version number selecting the outer license-file representation. */
export type ContainerVersion = number;

/** Recursive TypeScript utility that makes an object's properties and nested array values read-only. */
export type DeepReadonly<T> =
  T extends (...args: never[]) => unknown
    ? T
    : T extends readonly (infer U)[]
      ? readonly DeepReadonly<U>[]
      : T extends object
        ? { readonly [K in keyof T]: DeepReadonly<T[K]> }
        : T;
