import type { JsonObject, JsonValue } from "./common.js";

/** JSON value permitted in the document's unsigned display metadata. */
export type LicenseMetadataValue = JsonValue;
/** JSON object used for display-only metadata. */
export type LicenseMetadataJSON = JsonObject;

/** Display information about the software product associated with a license. */
export type LicenseSoftwareMetadata = Readonly<{
  name: string;
  identifier?: string;
  version?: string;
  vendor?: string;
  description?: string;
  websiteUrl?: string;
  logoUrl?: string;
}>;

/** Display information and support links for the publisher; it is not an issuer trust record. */
export type LicenseIssuerMetadata = Readonly<{
  name: string;
  websiteUrl?: string;
  supportUrl?: string;
  privacyPolicyUrl?: string;
  termsOfServiceUrl?: string;
}>;

/** Display information about the application build or channel associated with the license. */
export type LicenseApplicationMetadata = Readonly<{
  name: string;
  identifier?: string;
  version?: string;
  build?: string;
  channel?: string;
  websiteUrl?: string;
  iconUrl?: string;
}>;

/** Optional display information about the operating system or runtime environment. */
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
