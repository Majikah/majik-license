import type { IsoDateTime } from "./common.js";

/** Time window for which a license grant may be used; omitted expiry means no date-based expiry. */
export interface LicenseValidity {
  readonly issuedAt: IsoDateTime;
  readonly notBefore?: IsoDateTime;
  readonly expiresAt?: IsoDateTime;
}

/** Current time and whether that time came from a trusted host source. */
export interface TimeContext {
  readonly now: IsoDateTime;
  readonly trusted: boolean;
}
