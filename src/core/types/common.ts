/** JSON-compatible values permitted in public metadata and extensions. */
export type JsonPrimitive = string | number | boolean | null;
export type JsonValue =
  | JsonPrimitive
  | readonly JsonValue[]
  | { readonly [key: string]: JsonValue };
export type JsonObject = { readonly [key: string]: JsonValue };

export type MaybePromise<T> = T | Promise<T>;
export type IsoDateTime = string;
export type Base64Url = string;
export type LicenseId = string;
export type IssuerId = string;
export type SubjectId = string;
export type AudienceId = string;
export type EntitlementName = string;
export type KeyId = string;
export type KeyFingerprint = string;
export type ProtocolVersion = number;
export type PayloadSchemaVersion = number;
export type ContainerVersion = number;

export type DeepReadonly<T> =
  T extends (...args: never[]) => unknown
    ? T
    : T extends readonly (infer U)[]
      ? readonly DeepReadonly<U>[]
      : T extends object
        ? { readonly [K in keyof T]: DeepReadonly<T[K]> }
        : T;
