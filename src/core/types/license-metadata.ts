import type { JsonObject, JsonValue } from "./common.js";

export type LicenseMetadataValue = JsonValue;
export type LicenseMetadataJSON = JsonObject;

export type LicenseSoftwareMetadata = Readonly<{
  name: string;
  identifier?: string;
  version?: string;
  vendor?: string;
  description?: string;
  websiteUrl?: string;
  logoUrl?: string;
}>;

export type LicenseIssuerMetadata = Readonly<{
  name: string;
  websiteUrl?: string;
  supportUrl?: string;
  privacyPolicyUrl?: string;
  termsOfServiceUrl?: string;
}>;

export type LicenseApplicationMetadata = Readonly<{
  name: string;
  identifier?: string;
  version?: string;
  build?: string;
  channel?: string;
  websiteUrl?: string;
  iconUrl?: string;
}>;

export type LicensePlatformMetadata = Readonly<{
  name: string;
  version?: string;
  architecture?: string;
  runtime?: string;
  runtimeVersion?: string;
}>;

/**
 * Unsigned, display-only information stored on the outer MJKLIC document.
 *
 * TRequired and TOptional describe application-defined, flattened JSON fields.
 * They are presentation extensions and must never be used for authorization.
 */
export type LicenseMetadata<
  TRequired extends Record<string, JsonValue> = Record<never, never>,
  TOptional extends Record<string, JsonValue> = Record<never, never>,
> = Readonly<{
  software: LicenseSoftwareMetadata;
  issuer: LicenseIssuerMetadata;
  application: LicenseApplicationMetadata;
  platform?: LicensePlatformMetadata;
  description?: string;
} & TRequired & Partial<TOptional>>;
