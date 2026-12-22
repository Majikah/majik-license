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
import type { PublicKeyDescriptor, SubjectKeyBinding } from "../core/types/key.js";

/** Independently trusted activation-authority key; never sourced from the receipt. */
export interface TrustedActivationAuthority {
  readonly authorityId: string;
  readonly keyId: string;
  readonly signerId: string;
  readonly keys: readonly PublicKeyDescriptor[];
  readonly status: "active" | "retired" | "revoked";
  readonly notBefore?: IsoDateTime;
  readonly expiresAt?: IsoDateTime;
  /** Required for a retired key; receipts must have been signed before this instant. */
  readonly retiredAt?: IsoDateTime;
  /** Omit for a globally trusted authority; otherwise restrict it to these issuers. */
  readonly allowedIssuerIds?: readonly IssuerId[];
}

/** Resolves activation signing keys from an independent trust source. */
export interface ActivationAuthorityTrustProvider {
  resolve(
    authorityId: string,
    keyId: string,
  ): Promise<TrustedActivationAuthority | undefined>;
}

/** Verifier-derived context; values must come from the finalized license and trusted caller/device context. */
export interface ActivationReceiptVerificationContext {
  readonly licenseId: LicenseId;
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly issuerId: IssuerId;
  readonly licenseIssuedAt: IsoDateTime;
  readonly licenseNotBefore?: IsoDateTime;
  readonly licenseExpiresAt?: IsoDateTime;
  readonly subjectId: SubjectId;
  readonly recipientKeyFingerprint: KeyFingerprint;
  /** The issuer-signed binding for pre-enrolled subjects; first-time enrollment is a separate flow. */
  readonly expectedSubjectKeyBinding?: SubjectKeyBinding;
  /** Must come from the local device-key resolver, never copied from the untrusted receipt. */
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
 * Implementations verify the receipt signature, authority trust, exact
 * license/subject/key binding, and validity. Stateful one-time challenge,
 * replay, activation-seat, and status policy must be supplied by the host.
 */
export interface ActivationReceiptVerifier {
  verify(
    receipt: ActivationReceiptV1,
    context: ActivationReceiptVerificationContext,
  ): Promise<ActivationReceiptVerificationResult>;
}
