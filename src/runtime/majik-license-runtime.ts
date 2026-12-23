import { MajikLicenseAuthorizationError, MajikLicenseInputError, MajikLicensePolicyError, MajikLicenseVerificationError } from "../core/errors/index.js";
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

  /** Optional application helper that verifies a license before evaluating entitlements or running protected callbacks. */
  static create(options: MajikLicenseRuntimeOptions): MajikLicenseRuntime {
    if (!options?.license || !options.verifier) {
      throw new MajikLicenseInputError("Runtime requires a license and verifier");
    }
    if (options.verificationOptionsProvider !== undefined &&
        typeof options.verificationOptionsProvider !== "function") {
      throw new MajikLicenseInputError("verificationOptionsProvider must be a function");
    }
    return new MajikLicenseRuntime(options);
  }

  /** Run verification using the configured static context and any fresh per-call context. */
  async verifyDetailed(): Promise<VerificationResult> {
    const dynamicOptions = this.#options.verificationOptionsProvider
      ? await this.#options.verificationOptionsProvider()
      : undefined;
    if (dynamicOptions !== undefined &&
        (typeof dynamicOptions !== "object" || dynamicOptions === null || Array.isArray(dynamicOptions))) {
      throw new MajikLicenseInputError("verificationOptionsProvider must return a verification options object");
    }
    const verification = Object.freeze({
      ...(this.#options.verification ?? {}),
      ...(dynamicOptions ?? {}),
    });
    return this.#options.verifier.verifyDetailed(this.#options.license, verification);
  }

  /** Return whether the current license passes verification. */
  async verify(): Promise<boolean> {
  /** Run verification using the configured static context and any fresh per-call context. */
    return (await this.verifyDetailed()).valid;
  }

  /** Throw a structured verification error when the current license does not pass. */
  async verifyOrThrow(): Promise<void> {
  /** Run verification using the configured static context and any fresh per-call context. */
    const result = await this.verifyDetailed();
    if (!result.valid) throw new MajikLicenseVerificationError(result);
  }

  /** Return true only when the license is verified, finalized, usable, and grants the requested entitlement. */
  async hasEntitlement(requirement: EntitlementRequirement): Promise<boolean> {
    this.assertRequirement(requirement);
  /** Run verification using the configured static context and any fresh per-call context. */
    const result = await this.verifyDetailed();
    if (!result.valid || !result.finalized || !result.usable) return false;
    return this.hasEntitlementAfterVerification(requirement);
  }

  /** Require a usable license and the requested entitlement, throwing when either check fails. */
  async assertEntitlement(requirement: EntitlementRequirement): Promise<void> {
    this.assertRequirement(requirement);
  /** Run verification using the configured static context and any fresh per-call context. */
    const result = await this.verifyDetailed();
    if (!result.valid || !result.finalized) throw new MajikLicenseVerificationError(result);
    if (!result.usable) {
      throw new MajikLicenseAuthorizationError(
        result.activationStatus === "required"
          ? "License is verified but requires activation before use"
          : "License is not currently usable under the configured runtime policy",
        { context: { activationStatus: result.activationStatus } },
      );
    }
    if (!this.hasEntitlementAfterVerification(requirement)) {
      throw new MajikLicensePolicyError("Required license entitlement is not granted", {
        context: { entitlement: requirement.name, subjectId: requirement.subjectId ?? "" },
      });
    }
  }

  /** Wrap an operation so the required entitlement is checked before the callback runs. */
  protect<TArgs extends readonly unknown[], TResult>(
    callback: (...args: TArgs) => TResult | Promise<TResult>,
    requirement: EntitlementRequirement,
  ): ProtectedCallback<TArgs, TResult> {
    return async (...args: TArgs): Promise<TResult> => {
      await this.assertEntitlement(requirement);
      return await callback(...args);
    };
  }

  private assertRequirement(requirement: EntitlementRequirement): void {
    if (!requirement || typeof requirement.name !== "string" || requirement.name.length === 0) {
      throw new MajikLicenseInputError("Entitlement requirement must include a name");
    }
    if (requirement.minimumQuantity !== undefined &&
        (!Number.isSafeInteger(requirement.minimumQuantity) || requirement.minimumQuantity < 0)) {
      throw new MajikLicenseInputError("minimumQuantity must be a non-negative safe integer");
    }
  }

  private hasEntitlementAfterVerification(requirement: EntitlementRequirement): boolean {
    if (requirement.subjectId && !this.#options.license.payload.subjects.some((subject) => subject.subjectId === requirement.subjectId)) return false;
    return this.#options.license.getEntitlements(requirement.subjectId).some((grant) => {
      if (grant.name !== requirement.name) return false;
      return requirement.minimumQuantity === undefined || (grant.quantity ?? 0) >= requirement.minimumQuantity;
    });
  }
}
