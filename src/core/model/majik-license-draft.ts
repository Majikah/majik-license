import { validateLicensePayloadV1 } from "../validation/payload-validator.js";
import { resolveLicenseLimits, type LicenseLimits } from "../limits.js";
import type { LicensePayloadV1 } from "../types/payload.js";
import type { LicenseMetadata } from "../types/license-metadata.js";
import { validateLicenseMetadata } from "../validation/license-metadata-validator.js";

/** Validated unsigned issuer input. A draft is not a license and grants no rights. */
export class MajikLicenseDraft {
  readonly payload: LicensePayloadV1;
  readonly metadata?: LicenseMetadata;
  readonly #limits: LicenseLimits;

  private constructor(
    payload: LicensePayloadV1,
    limits: LicenseLimits,
    metadata?: LicenseMetadata,
  ) {
    this.payload = payload;
    this.#limits = limits;
    if (metadata !== undefined) this.metadata = metadata;
    Object.freeze(this);
  }

  /** Immutable validated unsigned draft used as the input to issuer signing operations. */
  static create(input: unknown, overrides?: Partial<LicenseLimits>): MajikLicenseDraft {
    const limits = resolveLicenseLimits(overrides);
    return new MajikLicenseDraft(validateLicensePayloadV1(input, limits), limits);
  }

  /** Return a new unsigned draft with replacement validated claims, retaining its metadata and limits. */
  withPayload(input: unknown): MajikLicenseDraft {
    return new MajikLicenseDraft(
      validateLicensePayloadV1(input, this.#limits),
      this.#limits,
      this.metadata,
    );
  }

  /** Return a new draft with replacement display metadata; undefined removes it. */
  withMetadata<TMetadata extends LicenseMetadata>(metadata: TMetadata | undefined): MajikLicenseDraft {
    return new MajikLicenseDraft(
      this.payload,
      this.#limits,
      metadata === undefined ? undefined : validateLicenseMetadata(metadata, this.#limits),
    );
  }

  /** Return the normalized validated payload for serialization or further processing. */
  toJSON(): LicensePayloadV1 {
    return this.payload;
  }
}
