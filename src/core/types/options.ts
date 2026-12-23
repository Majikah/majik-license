import type { SignatureAlgorithmPolicy } from "./algorithm.js";
import type { LicenseLimits } from "../limits.js";
import type { ActivationReceiptV1 } from "./activation.js";
import type { SubjectSessionProofV1 } from "./subject-proof.js";
import type { DeviceProofV1 } from "./device.js";
import type { SubjectEnrollmentProofInputV1 } from "./subject-enrollment.js";

export interface IssueOptions {
  readonly signaturePolicy?: SignatureAlgorithmPolicy;
  /** One transient proof for each subject public-key binding in the draft. */
  readonly subjectEnrollmentProofs?: readonly SubjectEnrollmentProofInputV1[];
}

export interface FactoryOptions {
  readonly limits?: Partial<LicenseLimits>;
}

export interface VerificationOptions {
  readonly audience?: string;
  readonly subjectId?: string;
  readonly now?: string;
  /** Running app version; the host must supply an authoritative value. */
  readonly applicationVersion?: string;
  /** Current region from a trusted host/location policy, not an arbitrary license claim. */
  readonly region?: string;
  /** Authoritative device count from the host's device registry. */
  readonly deviceCount?: number;
  /** Current subject-scoped device registration selector from authenticated host/device context; never proof by itself. */
  readonly deviceKeyFingerprint?: string;
  readonly requireRevocationCheck?: boolean;
  /** Maximum age of trusted revocation evidence; defaults to five minutes and is capped at 24 hours. */
  readonly maximumRevocationStatusAgeSeconds?: number;
  /** Detached receipt for licenses whose signed activation policy is required. */
  readonly activationReceipt?: ActivationReceiptV1;
  /** Detached proof of current control of the issuer-enrolled subject key. */
  readonly subjectSessionProof?: SubjectSessionProofV1;
  /** Detached proof of current control of a trusted registered device key. */
  readonly deviceProof?: DeviceProofV1;
}

export interface SerializationOptions {
  readonly format: "cbor" | "mjklic";
}
