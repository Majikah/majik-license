import type {
  ActivationReceiptV1,
  ActivationAuthorityDescriptor,
} from "../core/types/activation.js";
import type {
  IsoDateTime,
  IssuerId,
  KeyFingerprint,
  LicenseId,
  SubjectId,
} from "../core/types/common.js";
import type { LicenseDigest } from "../core/types/proofs.js";
import type { AlgorithmId } from "../core/types/algorithm.js";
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
  readonly expectedSubjectKeyBinding: SubjectKeyBinding;
  /** Must come from the local device-key resolver, never copied from the untrusted receipt. */
  readonly deviceKeyFingerprint?: KeyFingerprint;
  readonly now: IsoDateTime;
}

/**
 * Request to issue a server-side, single-use activation challenge.
 *
 * The caller must supply values derived from an authenticated subject and a
 * verified finalized license. The provider generates the unpredictable ID,
 * persists the challenge, applies its configured seat policy, and reserves a
 * seat when that policy requires one. Seat limits are service configuration;
 * they must never be accepted from receipt fields or this request.
 */
export interface ActivationChallengeRequest {
  readonly activationAuthority: ActivationAuthorityDescriptor;
  readonly licenseId: LicenseId;
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly issuerId: IssuerId;
  readonly licenseIssuedAt: IsoDateTime;
  readonly licenseNotBefore?: IsoDateTime;
  readonly licenseExpiresAt?: IsoDateTime;
  readonly subjectId: SubjectId;
  readonly recipientKeyFingerprint: KeyFingerprint;
  readonly deviceKeyFingerprint?: KeyFingerprint;
  /** Optional service-defined pool/scope selector, validated by the provider. */
  readonly activationScope?: string;
}

/** Opaque challenge issued by the state provider; copy its seat/scope fields into the signed receipt. */
export interface ActivationChallengeV1 {
  readonly challengeId: string;
  readonly issuedAt: IsoDateTime;
  readonly expiresAt: IsoDateTime;
  readonly seatReference?: string;
  readonly activationScope?: string;
}

export type ActivationChallengeIssueResult =
  | { readonly status: "issued"; readonly challenge: ActivationChallengeV1 }
  | { readonly status: "seat-limit-exceeded" };

/** Exact receipt bindings presented for atomic challenge consumption and seat activation. */
export interface ActivationStateConsumptionRequest {
  readonly activationAuthority: ActivationAuthorityDescriptor;
  readonly challengeId: string;
  readonly activationId: string;
  readonly licenseId: LicenseId;
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly issuerId: IssuerId;
  readonly subjectId: SubjectId;
  readonly recipientKeyFingerprint: KeyFingerprint;
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly deviceKeyFingerprint?: KeyFingerprint;
  readonly activatedAt: IsoDateTime;
  readonly expiresAt?: IsoDateTime;
  readonly seatReference?: string;
  readonly activationScope?: string;
}

export type ActivationStateConsumptionResult =
  | { readonly status: "consumed" }
  /** Idempotent only for the exact same still-active activation tuple. */
  | { readonly status: "already-active" }
  | { readonly status: "challenge-not-found" }
  | { readonly status: "challenge-expired" }
  | { readonly status: "challenge-binding-mismatch" }
  | { readonly status: "replay-detected" }
  | { readonly status: "activation-id-conflict" }
  | { readonly status: "seat-limit-exceeded" }
  | { readonly status: "seat-reservation-invalid" };

/**
 * Durable, transactional activation challenge and seat-state boundary.
 *
 * Production implementations must use shared durable storage and atomic
 * transactions/unique constraints. An in-memory set or process-local mutex
 * is not sufficient when multiple workers or service instances can verify.
 */
export interface ActivationStateProvider {
  /**
   * Persist a high-entropy challenge and atomically reserve a configured seat.
   * Expired, unconsumed reservations must be reclaimable.
   */
  issueChallenge(
    request: ActivationChallengeRequest,
  ): Promise<ActivationChallengeIssueResult>;

  /**
   * Atomically compare every binding, consume the one-time challenge, enforce
   * activationId uniqueness, and commit its seat reservation. Repeating the
   * exact same still-active activation may return already-active; any changed
   * binding or second activation for the challenge must fail.
   */
  consumeChallenge(
    request: ActivationStateConsumptionRequest,
  ): Promise<ActivationStateConsumptionResult>;
}

/** Minimal result of checking a detached activation receipt and its state. */
export interface ActivationReceiptVerificationResult {
  readonly valid: boolean;
  readonly reasonCode?: string;
}

/**
 * Independent activation-authority trust and receipt verification boundary.
 * Implementations verify the receipt signature, authority trust, exact
 * license/subject/key binding, validity, and durable challenge/seat state.
 */
export interface ActivationReceiptVerifier {
  verify(
    receipt: ActivationReceiptV1,
    context: ActivationReceiptVerificationContext,
  ): Promise<ActivationReceiptVerificationResult>;
}
