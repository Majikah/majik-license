export type MajikLicenseErrorCategory =
  | "INPUT" | "PARSE" | "LIMIT" | "SCHEMA" | "CONFIGURATION"
  | "CRYPTO" | "TRUST" | "SIGNATURE" | "POLICY" | "VALIDITY"
  | "DEVICE" | "REVOCATION" | "AUTHORIZATION" | "VERIFICATION"
  | "UNSUPPORTED_VERSION" | "NOT_IMPLEMENTED";

export type SafeErrorValue = string | number | boolean;
export type SafeErrorContext = Readonly<Record<string, SafeErrorValue>>;

export interface MajikLicenseErrorOptions {
  readonly code: string;
  readonly category: MajikLicenseErrorCategory;
  readonly cause?: unknown;
  readonly context?: SafeErrorContext;
}

/** Stable, non-secret-bearing SDK error base class. */
export class MajikLicenseError extends Error {
  readonly code: string;
  readonly category: MajikLicenseErrorCategory;
  readonly context?: SafeErrorContext;

  /** Create a structured error with a stable code/category and optional safe context and cause. */
  constructor(message: string, options: MajikLicenseErrorOptions) {
    super(message, options.cause === undefined ? undefined : { cause: options.cause });
    this.name = new.target.name;
    this.code = options.code;
    this.category = options.category;
    this.context = options.context ? Object.freeze({ ...options.context }) : undefined;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}
