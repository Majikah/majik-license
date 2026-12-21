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
  | "revocation"
  | "device";

export interface VerificationIssue {
  readonly code: string;
  readonly message: string;
  readonly check: VerificationCheck;
  readonly context?: Readonly<Record<string, string | number | boolean>>;
}

export interface VerificationResult {
  readonly valid: boolean;
  readonly finalized: boolean;
  readonly checks: Readonly<Record<VerificationCheck, boolean | "not-applicable">>;
  readonly issues: readonly VerificationIssue[];
}

export type Result<T, E = Error> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: E };
