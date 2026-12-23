import { validateLicensePayloadV1 } from "../validation/payload-validator.js";
import type { LicenseLimits } from "../limits.js";
import type { LicensePayloadV1 } from "../types/payload.js";
import type { LicenseMetadata } from "../types/license-metadata.js";
import { validateLicenseMetadata } from "../validation/license-metadata-validator.js";

/** Validated unsigned issuer input. A draft is not a license and grants no rights. */
export class MajikLicenseDraft {
  readonly payload: LicensePayloadV1;
  readonly metadata?: LicenseMetadata;

  private constructor(payload: LicensePayloadV1, metadata?: LicenseMetadata) {
    this.payload = payload;
    if (metadata !== undefined) this.metadata = metadata;
    Object.freeze(this);
  }

  static create(input: unknown, limits?: Partial<LicenseLimits>): MajikLicenseDraft {
    return new MajikLicenseDraft(validateLicensePayloadV1(input, limits));
  }

  /** Return a new draft with replacement display metadata; undefined removes it. */
  withMetadata<TMetadata extends LicenseMetadata>(metadata: TMetadata): MajikLicenseDraft;
  withMetadata(metadata: undefined): MajikLicenseDraft;
  withMetadata(metadata: LicenseMetadata | undefined): MajikLicenseDraft {
    return new MajikLicenseDraft(
      this.payload,
      metadata === undefined ? undefined : validateLicenseMetadata(metadata),
    );
  }

  toJSON(): LicensePayloadV1 {
    return this.payload;
  }
}
