import type { SignatureAlgorithmPolicy } from "./algorithm.js";
import type { LicenseLimits } from "../limits.js";
import type { ActivationReceiptV1 } from "./activation.js";

export interface IssueOptions {
  readonly signaturePolicy?: SignatureAlgorithmPolicy;
}

export interface FactoryOptions {
  readonly limits?: Partial<LicenseLimits>;
}

export interface VerificationOptions {
  readonly audience?: string;
  readonly subjectId?: string;
  readonly now?: string;
  /** Context used by signed application-version, region, and device-count constraints. */
  readonly applicationVersion?: string;
  readonly region?: string;
  readonly deviceCount?: number;
  readonly requireRevocationCheck?: boolean;
  /** Detached receipt for licenses whose signed activation policy is required. */
  readonly activationReceipt?: ActivationReceiptV1;
}

export interface SerializationOptions {
  readonly format: "cbor" | "mjklic";
}
