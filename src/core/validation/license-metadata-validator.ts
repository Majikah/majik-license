import {
  MajikLicenseInputError,
  MajikLicenseLimitError,
} from "../errors/index.js";
import { resolveLicenseLimits, type LicenseLimits } from "../limits.js";
import type { JsonValue } from "../types/common.js";
import type {
  LicenseApplicationMetadata,
  LicenseIssuerMetadata,
  LicenseMetadata,
  LicensePlatformMetadata,
  LicenseSoftwareMetadata,
} from "../types/license-metadata.js";
import {
  assertExactKeys,
  assertNoUndefinedFields,
  assertPlainRecord,
  assertString,
  cloneAndFreezeJsonObject,
} from "./guards.js";

const ROOT_FIELDS = new Set(["software", "issuer", "application", "platform", "description"]);
const PROTOTYPE_SENSITIVE_KEYS = new Set([
  "__proto__",
  "prototype",
  "constructor",
  "tostring",
  "tolocalestring",
  "valueof",
  "hasownproperty",
  "isprototypeof",
  "propertyisenumerable",
  "__definegetter__",
  "__definesetter__",
  "__lookupgetter__",
  "__lookupsetter__",
]);
const SECRET_FIELD_PATTERNS = [
  /private.*key/,
  /key.*private/,
  /secret.*key/,
  /secret.*material/,
  /private.*material/,
  /(?:mnemonic|passphrase|password|recovery|seedphrase|seedbytes)/,
  /(?:symmetric|derived).*secret/,
  /(?:secret|credential|token)/,
] as const;

function assertWellFormedUnicode(value: string, field: string): void {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new MajikLicenseInputError(field + " contains malformed Unicode");
      }
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new MajikLicenseInputError(field + " contains malformed Unicode");
    }
  }
}

function normalizeKey(key: string, field: string, maximumBytes: number): string {
  assertString(key, field, maximumBytes);
  assertWellFormedUnicode(key, field);
  const normalized = key.replace(/[-_]/g, "").toLowerCase();
  if (PROTOTYPE_SENSITIVE_KEYS.has(key.toLowerCase()) ||
      SECRET_FIELD_PATTERNS.some((pattern) => pattern.test(normalized))) {
    throw new MajikLicenseInputError(field + " uses a reserved or secret-bearing property name");
  }
  return key;
}

function isJsonValueArray(value: JsonValue): value is readonly JsonValue[] {
  return Array.isArray(value);
}

function assertMetadataBudget(value: JsonValue, limits: LicenseLimits): void {
  const pending: Array<{ readonly value: JsonValue; readonly depth: number; readonly path: string }> = [
    { value, depth: 0, path: "metadata" },
  ];
  let nodes = 0;
  let bytes = 0;
  const encoder = new TextEncoder();

  while (pending.length > 0) {
    const item = pending.pop();
    if (!item) continue;
    nodes += 1;
    if (nodes > limits.maxNodes) {
      throw new MajikLicenseLimitError("License metadata exceeds the aggregate node limit", {
        context: { maximumNodes: limits.maxNodes },
      });
    }
    if (item.depth > limits.maxNestingDepth) {
      throw new MajikLicenseLimitError("License metadata exceeds the maximum nesting depth", {
        context: { path: item.path, maximumDepth: limits.maxNestingDepth },
      });
    }

    if (typeof item.value === "string") {
      assertWellFormedUnicode(item.value, item.path);
      bytes += encoder.encode(item.value).byteLength;
    } else if (item.value !== null && typeof item.value === "object") {
      if (isJsonValueArray(item.value)) {
        for (let index = 0; index < item.value.length; index += 1) {
          const child = item.value[index];
          if (child === undefined) {
            throw new MajikLicenseInputError(
              item.path + " must be a dense array without undefined values",
            );
          }
          pending.push({
            value: child,
            depth: item.depth + 1,
            path: item.path + "[" + index + "]",
          });
        }
      } else {
        for (const [key, child] of Object.entries(item.value)) {
          normalizeKey(key, item.path + "." + key, limits.maxMetadataStringBytes);
          bytes += encoder.encode(key).byteLength;
          pending.push({
            value: child,
            depth: item.depth + 1,
            path: item.path + "." + key,
          });
        }
      }
    }

    if (bytes > limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("License metadata exceeds the aggregate document byte limit", {
        context: { maximum: limits.maxDocumentBytes },
      });
    }
  }
}

function sectionRecord(
  value: JsonValue | undefined,
  field: string,
  allowedKeys: readonly string[],
): Record<string, unknown> {
  const record = assertPlainRecord(value, field);
  assertExactKeys(record, allowedKeys, field);
  assertNoUndefinedFields(record, field);
  return record;
}

function requiredString(record: Record<string, unknown>, key: string, field: string, limits: LicenseLimits): string {
  const value = record[key];
  assertString(value, field, limits.maxMetadataStringBytes);
  assertWellFormedUnicode(value, field);
  return value;
}

function optionalString(
  record: Record<string, unknown>,
  key: string,
  field: string,
  limits: LicenseLimits,
  url = false,
): string | undefined {
  if (!Object.hasOwn(record, key)) return undefined;
  const value = requiredString(record, key, field, limits);
  if (url) assertHttpUrl(value, field);
  return value;
}

function assertHttpUrl(value: string, field: string): void {
  if (!/^https?:\/\//i.test(value)) {
    throw new MajikLicenseInputError(field + " must be an absolute HTTP(S) URL");
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new MajikLicenseInputError(field + " must be a valid absolute HTTP(S) URL");
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      parsed.hostname.length === 0 ||
      parsed.username.length > 0 ||
      parsed.password.length > 0) {
    throw new MajikLicenseInputError(field + " must be an HTTP(S) URL without embedded credentials");
  }
}

function validateSoftware(value: JsonValue | undefined, limits: LicenseLimits): LicenseSoftwareMetadata {
  const field = "metadata.software";
  const record = sectionRecord(value, field, [
    "name", "identifier", "version", "vendor", "description", "websiteUrl", "logoUrl",
  ]);
  const name = requiredString(record, "name", field + ".name", limits);
  const identifier = optionalString(record, "identifier", field + ".identifier", limits);
  const version = optionalString(record, "version", field + ".version", limits);
  const vendor = optionalString(record, "vendor", field + ".vendor", limits);
  const description = optionalString(record, "description", field + ".description", limits);
  const websiteUrl = optionalString(record, "websiteUrl", field + ".websiteUrl", limits, true);
  const logoUrl = optionalString(record, "logoUrl", field + ".logoUrl", limits, true);
  return Object.freeze({
    name,
    ...(identifier !== undefined ? { identifier } : {}),
    ...(version !== undefined ? { version } : {}),
    ...(vendor !== undefined ? { vendor } : {}),
    ...(description !== undefined ? { description } : {}),
    ...(websiteUrl !== undefined ? { websiteUrl } : {}),
    ...(logoUrl !== undefined ? { logoUrl } : {}),
  });
}

function validateIssuer(value: JsonValue | undefined, limits: LicenseLimits): LicenseIssuerMetadata {
  const field = "metadata.issuer";
  const record = sectionRecord(value, field, [
    "name", "websiteUrl", "supportUrl", "privacyPolicyUrl", "termsOfServiceUrl",
  ]);
  const name = requiredString(record, "name", field + ".name", limits);
  const websiteUrl = optionalString(record, "websiteUrl", field + ".websiteUrl", limits, true);
  const supportUrl = optionalString(record, "supportUrl", field + ".supportUrl", limits, true);
  const privacyPolicyUrl = optionalString(record, "privacyPolicyUrl", field + ".privacyPolicyUrl", limits, true);
  const termsOfServiceUrl = optionalString(record, "termsOfServiceUrl", field + ".termsOfServiceUrl", limits, true);
  return Object.freeze({
    name,
    ...(websiteUrl !== undefined ? { websiteUrl } : {}),
    ...(supportUrl !== undefined ? { supportUrl } : {}),
    ...(privacyPolicyUrl !== undefined ? { privacyPolicyUrl } : {}),
    ...(termsOfServiceUrl !== undefined ? { termsOfServiceUrl } : {}),
  });
}

function validateApplication(value: JsonValue | undefined, limits: LicenseLimits): LicenseApplicationMetadata {
  const field = "metadata.application";
  const record = sectionRecord(value, field, [
    "name", "identifier", "version", "build", "channel", "websiteUrl", "iconUrl",
  ]);
  const name = requiredString(record, "name", field + ".name", limits);
  const identifier = optionalString(record, "identifier", field + ".identifier", limits);
  const version = optionalString(record, "version", field + ".version", limits);
  const build = optionalString(record, "build", field + ".build", limits);
  const channel = optionalString(record, "channel", field + ".channel", limits);
  const websiteUrl = optionalString(record, "websiteUrl", field + ".websiteUrl", limits, true);
  const iconUrl = optionalString(record, "iconUrl", field + ".iconUrl", limits, true);
  return Object.freeze({
    name,
    ...(identifier !== undefined ? { identifier } : {}),
    ...(version !== undefined ? { version } : {}),
    ...(build !== undefined ? { build } : {}),
    ...(channel !== undefined ? { channel } : {}),
    ...(websiteUrl !== undefined ? { websiteUrl } : {}),
    ...(iconUrl !== undefined ? { iconUrl } : {}),
  });
}

function validatePlatform(value: JsonValue | undefined, limits: LicenseLimits): LicensePlatformMetadata {
  const field = "metadata.platform";
  const record = sectionRecord(value, field, [
    "name", "version", "architecture", "runtime", "runtimeVersion",
  ]);
  const name = requiredString(record, "name", field + ".name", limits);
  const version = optionalString(record, "version", field + ".version", limits);
  const architecture = optionalString(record, "architecture", field + ".architecture", limits);
  const runtime = optionalString(record, "runtime", field + ".runtime", limits);
  const runtimeVersion = optionalString(record, "runtimeVersion", field + ".runtimeVersion", limits);
  return Object.freeze({
    name,
    ...(version !== undefined ? { version } : {}),
    ...(architecture !== undefined ? { architecture } : {}),
    ...(runtime !== undefined ? { runtime } : {}),
    ...(runtimeVersion !== undefined ? { runtimeVersion } : {}),
  });
}

/**
 * Validates and deep-snapshots unsigned, display-only metadata.
 * This function never verifies identity and does not establish trust.
 */
export function validateLicenseMetadata(
  input: unknown,
  overrides: Partial<LicenseLimits> = {},
): LicenseMetadata {
  const limits = resolveLicenseLimits(overrides);
  const cloned = cloneAndFreezeJsonObject(
    input,
    limits.maxNestingDepth,
    "metadata",
    limits.maxMetadataStringBytes,
  );
  assertMetadataBudget(cloned, limits);

  const record = assertPlainRecord(cloned, "metadata");
  const keys = Object.keys(record);
  const customKeys = keys.filter((key) => !ROOT_FIELDS.has(key));
  if (customKeys.length > limits.maxExtensions) {
    throw new MajikLicenseLimitError("License metadata contains too many custom fields", {
      context: { maximumCustomFields: limits.maxExtensions },
    });
  }
  for (const key of keys) {
    normalizeKey(key, "metadata." + key, limits.maxMetadataStringBytes);
  }
  for (const required of ["software", "issuer", "application"] as const) {
    if (!Object.hasOwn(record, required)) {
      throw new MajikLicenseInputError("metadata." + required + " is required");
    }
  }

  const software = validateSoftware(cloned["software"], limits);
  const issuer = validateIssuer(cloned["issuer"], limits);
  const application = validateApplication(cloned["application"], limits);
  const platform = Object.hasOwn(record, "platform")
    ? validatePlatform(cloned["platform"], limits)
    : undefined;
  const description = Object.hasOwn(record, "description")
    ? requiredString(record, "description", "metadata.description", limits)
    : undefined;

  const customFields: Record<string, JsonValue> = Object.create(null) as Record<string, JsonValue>;
  for (const key of customKeys) customFields[key] = cloned[key];

  return Object.freeze({
    software,
    issuer,
    application,
    ...(platform !== undefined ? { platform } : {}),
    ...(description !== undefined ? { description } : {}),
    ...customFields,
  }) as LicenseMetadata;
}
