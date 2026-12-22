import type {
  ActivationReceiptV1,
} from "../core/types/activation.js";
import type {
  IsoDateTime,
  IssuerId,
  KeyFingerprint,
  LicenseId,
  SubjectId,
} from "../core/types/common.js";
import type { LicenseDigest } from "../core/types/proofs.js";
import type { SubjectKeyBinding } from "../core/types/key.js";

/** Verifier-derived context; values must come from the finalized license and caller identity. */
export interface ActivationReceiptVerificationContext {
  readonly licenseId: LicenseId;
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly issuerId: IssuerId;
  readonly subjectId: SubjectId;
  readonly recipientKeyFingerprint: KeyFingerprint;
  /** When present, the receipt binding must exactly match this issuer-signed license binding. */
  readonly expectedSubjectKeyBinding?: SubjectKeyBinding;
  readonly deviceKeyFingerprint?: KeyFingerprint;
  readonly now: IsoDateTime;
}

/** Minimal result of checking a detached activation receipt. */
export interface ActivationReceiptVerificationResult {
  readonly valid: boolean;
  readonly reasonCode?: string;
}

/**
 * Independent activation-authority trust and receipt verification boundary.
 * Implementations verify the receipt signature, authority trust/delegation,
 * exact license/subject/key binding, validity, and replay/status policy.
 */
export interface ActivationReceiptVerifier {
  verify(
    receipt: ActivationReceiptV1,
    context: ActivationReceiptVerificationContext,
  ): Promise<ActivationReceiptVerificationResult>;
}
