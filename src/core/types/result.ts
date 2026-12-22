import type { ActivationStatus } from "./activation.js";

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

export interface VerificationIssue {
  readonly code: string;
  readonly message: string;
  readonly check: VerificationCheck;
  readonly context?: Readonly<Record<string, string | number | boolean>>;
}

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

export type Result<T, E = Error> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: E };
