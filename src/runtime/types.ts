import type { MajikLicense } from "../core/model/majik-license.js";
import type { EntitlementRequirement } from "../core/types/entitlement.js";
import type { VerificationOptions } from "../core/types/options.js";
import type { MajikLicenseVerifier } from "../verifier/majik-license-verifier.js";

/** License, verifier, and static or per-call trusted context used by the runtime helper. */
export interface MajikLicenseRuntimeOptions {
  readonly license: MajikLicense;
  readonly verifier: MajikLicenseVerifier;
  /** Static contextual policy/evidence used when no per-operation provider is configured. */
  readonly verification?: VerificationOptions;
  /** Obtain current context and fresh proof evidence for each verification call. */
  readonly verificationOptionsProvider?: () => VerificationOptions | Promise<VerificationOptions>;
}

/** Async callback returned by protect(); it verifies its entitlement before invoking the original operation. */
export type ProtectedCallback<TArgs extends readonly unknown[], TResult> =
  (...args: TArgs) => Promise<TResult>;

/** Entitlement requirement used to describe a protected application feature. */
export interface ProtectOptions extends EntitlementRequirement {}
