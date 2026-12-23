import type { LicenseDocumentCodecs } from "../core/types/codecs.js";
import type { LicensePayloadV1 } from "../core/types/payload.js";
import type { LicenseSubject } from "../core/types/subject.js";
import type { LicenseValidity } from "../core/types/validity.js";

export type { LicenseDocumentCodecs } from "../core/types/codecs.js";

/**
 * Claims shared by single- and multi-user draft profiles.
 * Issuer identity, audience, entitlements, validity, and signed policies remain
 * explicit; the convenience API does not invent licensing policy.
 */
export type LicenseDraftCommonOptions = Omit<
  LicensePayloadV1,
  "schema" | "schemaVersion" | "subjects" | "validity"
> & {
  readonly validity: LicenseValidity;
};

/** Create a draft addressed to exactly one end user. */
export interface SingleUserLicenseDraftOptions extends LicenseDraftCommonOptions {
  readonly subject: LicenseSubject;
}

/** Create one license addressed to two or more distinct end users. */
export interface MultiUserLicenseDraftOptions extends LicenseDraftCommonOptions {
  readonly subjects: readonly [LicenseSubject, LicenseSubject, ...LicenseSubject[]];
}

/**
 * Create a perpetual license for one or more end users.
 * The validity input intentionally has no expiresAt field.
 */
export interface PerpetualLicenseDraftOptions
  extends Omit<LicensePayloadV1, "schema" | "schemaVersion" | "validity"> {
  readonly validity: Omit<LicenseValidity, "expiresAt">;
}
