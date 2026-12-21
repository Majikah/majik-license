import type { SignatureAlgorithmPolicy } from "./algorithm.js";
import type { LicenseLimits } from "../limits.js";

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
  readonly requireRevocationCheck?: boolean;
}

export interface SerializationOptions {
  readonly format: "cbor" | "mjklic";
}
