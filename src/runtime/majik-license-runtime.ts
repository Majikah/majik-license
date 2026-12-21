import { MajikLicenseAuthorizationError, MajikLicensePolicyError, MajikLicenseVerificationError } from "../core/errors/index.js";
import type { EntitlementRequirement } from "../core/types/entitlement.js";
import type { VerificationResult } from "../core/types/result.js";
import type { MajikLicenseRuntimeOptions, ProtectedCallback } from "./types.js";

/** Optional application facade. It delegates every trust decision to MajikLicenseVerifier. */
export class MajikLicenseRuntime {
  readonly #options: MajikLicenseRuntimeOptions;

  private constructor(options: MajikLicenseRuntimeOptions) {
    this.#options = options;
    Object.freeze(this);
  }

  static create(options: MajikLicenseRuntimeOptions): MajikLicenseRuntime {
    return new MajikLicenseRuntime(options);
  }

  verifyDetailed(): Promise<VerificationResult> {
    return this.#options.verifier.verifyDetailed(this.#options.license, this.#options.verification);
  }

  async verify(): Promise<boolean> {
    return (await this.verifyDetailed()).valid;
  }

  async verifyOrThrow(): Promise<void> {
    const result = await this.verifyDetailed();
    if (!result.valid) throw new MajikLicenseVerificationError(result);
  }

  async hasEntitlement(requirement: EntitlementRequirement): Promise<boolean> {
    const result = await this.verifyDetailed();
    if (!result.valid) return false;
    if (requirement.subjectId && !this.#options.license.payload.subjects.some((subject) => subject.subjectId === requirement.subjectId)) {
      return false;
    }
    const grants = this.#options.license.getEntitlements(requirement.subjectId);
    return grants.some((grant) => {
      if (grant.name !== requirement.name) return false;
      if (requirement.minimumQuantity !== undefined) return (grant.quantity ?? 0) >= requirement.minimumQuantity;
      return true;
    });
  }

  async assertEntitlement(requirement: EntitlementRequirement): Promise<void> {
    const result = await this.verifyDetailed();
    if (!result.valid) throw new MajikLicenseVerificationError(result);
    if (!await this.hasEntitlementAfterVerification(requirement)) {
      throw new MajikLicensePolicyError("Required license entitlement is not granted", {
        context: { entitlement: requirement.name, subjectId: requirement.subjectId ?? "" },
      });
    }
  }

  protect<TArgs extends readonly unknown[], TResult>(
    callback: (...args: TArgs) => TResult | Promise<TResult>,
    requirement: EntitlementRequirement,
  ): ProtectedCallback<TArgs, TResult> {
    return async (...args: TArgs): Promise<TResult> => {
      await this.assertEntitlement(requirement);
      return await callback(...args);
    };
  }

  private async hasEntitlementAfterVerification(requirement: EntitlementRequirement): Promise<boolean> {
    if (requirement.subjectId && !this.#options.license.payload.subjects.some((subject) => subject.subjectId === requirement.subjectId)) return false;
    return this.#options.license.getEntitlements(requirement.subjectId).some((grant) => {
      if (grant.name !== requirement.name) return false;
      return requirement.minimumQuantity === undefined || (grant.quantity ?? 0) >= requirement.minimumQuantity;
    });
  }
}
