import {
  MajikLicenseError,
  type MajikLicenseErrorOptions,
  type SafeErrorContext,
} from "./base.js";
import type { VerificationResult } from "../types/result.js";

type SubclassOptions = {
  readonly cause?: unknown;
  readonly context?: SafeErrorContext;
};

function options(
  code: string,
  category: MajikLicenseErrorOptions["category"],
  value: SubclassOptions = {},
): MajikLicenseErrorOptions {
  return { code, category, ...value };
}

export class MajikLicenseInputError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("INVALID_INPUT", "INPUT", value));
  }
}
export class MajikLicenseParseError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("PARSE_FAILED", "PARSE", value));
  }
}
export class MajikLicenseLimitError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("INPUT_LIMIT_EXCEEDED", "LIMIT", value));
  }
}
export class MajikLicenseSchemaError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("INVALID_SCHEMA", "SCHEMA", value));
  }
}
export class MajikLicenseConfigurationError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("INVALID_CONFIGURATION", "CONFIGURATION", value));
  }
}
export class MajikLicenseCryptoError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("CRYPTO_OPERATION_FAILED", "CRYPTO", value));
  }
}
export class MajikLicenseTrustError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("ISSUER_NOT_TRUSTED", "TRUST", value));
  }
}
export class MajikLicenseSignatureError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("SIGNATURE_INVALID", "SIGNATURE", value));
  }
}
export class MajikLicensePolicyError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("POLICY_REJECTED", "POLICY", value));
  }
}
export class MajikLicenseValidityError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("LICENSE_NOT_CURRENTLY_VALID", "VALIDITY", value));
  }
}
export class MajikLicenseDeviceError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("DEVICE_PROOF_FAILED", "DEVICE", value));
  }
}
export class MajikLicenseRevocationError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("REVOCATION_CHECK_FAILED", "REVOCATION", value));
  }
}
export class MajikLicenseAuthorizationError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("AUTHORIZATION_DENIED", "AUTHORIZATION", value));
  }
}
export class MajikLicenseVerificationError extends MajikLicenseError {
  readonly result: VerificationResult;

  /** Create a verification error that retains the complete structured verification result. */
  constructor(result: VerificationResult, value?: SubclassOptions) {
    super("MajikLicense verification failed", options("VERIFICATION_FAILED", "VERIFICATION", value));
    this.result = result;
  }
}
export class MajikLicenseUnsupportedVersionError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("UNSUPPORTED_VERSION", "UNSUPPORTED_VERSION", value));
  }
}
export class MajikLicenseNotImplementedError extends MajikLicenseError {
  /** Create a structured error with the stable code and category associated with this failure type. */
  constructor(message: string, value?: SubclassOptions) {
    super(message, options("NOT_IMPLEMENTED", "NOT_IMPLEMENTED", value));
  }
}

export * from "./base.js";
