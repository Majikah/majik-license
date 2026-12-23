import type { ActivationStatus } from "./activation.js";

/** Names one structural, cryptographic, contextual, or runtime check reported by the verifier. */
export type VerificationCheck =
  | "structure"
  | "version"
  | "issuer-trust"
  | "issuer-signature"
  | "algorithm-policy"
  | "recipient-acceptance"
  | "validity"
  | "audience"
  | "subject"
  | "constraints"
  | "seal"
  | "finalization-attestation"
  | "activation"
  | "revocation"
  | "device"
  | "extensions";

/** Safe, structured reason that a verification check did not pass. */
export interface VerificationIssue {
  readonly code: string;
  readonly message: string;
  readonly check: VerificationCheck;
  readonly context?: Readonly<Record<string, string | number | boolean>>;
}

/** Detailed outcome separating cryptographic validity, finalization, activation status, and current usability. */
export interface VerificationResult {
  readonly valid: boolean;
  readonly finalized: boolean;
  /** Signed activation-policy outcome, independent from document validity. */
  readonly activationStatus: ActivationStatus;
  /** True only when document verification and all applicable runtime gates pass. */
  readonly usable: boolean;
  readonly checks: Readonly<Record<VerificationCheck, boolean | "not-applicable">>;
  readonly issues: readonly VerificationIssue[];
}

/** Discriminated success or failure result carrying either a value or an error. */
export type Result<T, E = Error> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: E };
