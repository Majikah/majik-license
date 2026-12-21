import type { IsoDateTime } from "./common.js";

export interface LicenseValidity {
  readonly issuedAt: IsoDateTime;
  readonly notBefore?: IsoDateTime;
  readonly expiresAt?: IsoDateTime;
}

export interface TimeContext {
  readonly now: IsoDateTime;
  readonly trusted: boolean;
}
