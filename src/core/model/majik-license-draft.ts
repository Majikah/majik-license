import { validateLicensePayloadV1 } from "../validation/payload-validator.js";
import type { LicenseLimits } from "../limits.js";
import type { LicensePayloadV1 } from "../types/payload.js";

/** Validated unsigned issuer input. A draft is not a license and grants no rights. */
export class MajikLicenseDraft {
  readonly payload: LicensePayloadV1;

  private constructor(payload: LicensePayloadV1) {
    this.payload = payload;
    Object.freeze(this);
  }

  static create(input: unknown, limits?: Partial<LicenseLimits>): MajikLicenseDraft {
    return new MajikLicenseDraft(validateLicensePayloadV1(input, limits));
  }

  toJSON(): LicensePayloadV1 {
    return this.payload;
  }
}
