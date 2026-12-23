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
  JsonObject,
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
  /** Resolve the activation authority key from an independent trust source; never read it from the receipt. */
  resolve(
    authorityId: string,
    keyId: string,
  ): Promise<TrustedActivationAuthority | undefined>;
}

interface ActivationReceiptVerificationContextBase {
  readonly licenseId: LicenseId;
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly issuerId: IssuerId;
  readonly licenseIssuedAt: IsoDateTime;
  readonly licenseNotBefore?: IsoDateTime;
  readonly licenseExpiresAt?: IsoDateTime;
  readonly subjectId: SubjectId;
  readonly recipientKeyFingerprint: KeyFingerprint;
  /** Must come from the local device-key resolver, never copied from the untrusted receipt. */
  readonly deviceKeyFingerprint?: KeyFingerprint;
  readonly now: IsoDateTime;
}

/** Verifier-derived mode; first-time is selected only from the issuer-signed payload. */
export type ActivationReceiptVerificationContext =
  ActivationReceiptVerificationContextBase & (
    | {
        readonly recipientKeyEnrollment?: "pre-enrolled";
        /** Exact issuer-signed binding for a pre-enrolled subject. */
        readonly expectedSubjectKeyBinding: SubjectKeyBinding;
      }
    | {
        readonly recipientKeyEnrollment: "first-time";
        readonly expectedSubjectKeyBinding?: never;
      }
  );

/** Common, verifier-derived context required to issue a trusted activation challenge. */
interface ActivationChallengeRequestBase {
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

/**
 * Request to issue a server-side, single-use activation challenge.
 * The host must authenticate the account and derive subjectId before calling.
 * In first-time mode, the provider generates and persists the 32-byte nonce
 * and all key-set bindings before returning the challenge. It must cap the
 * challenge lifetime at 300 seconds and never expire after the license.
 */
export type ActivationChallengeRequest = ActivationChallengeRequestBase & (
  | { readonly recipientKeyEnrollment?: "pre-enrolled" }
  | {
      readonly recipientKeyEnrollment: "first-time";
      readonly recipientKeyBindingDigest: LicenseDigest;
      /** Exact recipient proof algorithm set in canonical sorted order. */
      readonly recipientKeyAlgorithms: readonly AlgorithmId[];
    }
);

interface ActivationChallengeV1Base {
  readonly challengeId: string;
  readonly issuedAt: IsoDateTime;
  readonly expiresAt: IsoDateTime;
  readonly seatReference?: string;
  readonly activationScope?: string;
}

/** Opaque challenge issued by the state provider; copy seat/scope fields into the signed receipt. */
export type ActivationChallengeV1 = ActivationChallengeV1Base & (
  | { readonly recipientKeyEnrollment?: "pre-enrolled" }
  | {
      readonly recipientKeyEnrollment: "first-time";
      /** Exactly 32 cryptographically random bytes generated and persisted by the state provider. */
      readonly nonce: Uint8Array;
      readonly recipientKeyFingerprint: KeyFingerprint;
      readonly recipientKeyBindingDigest: LicenseDigest;
      /** Exact recipient proof algorithm set in canonical sorted order. */
      readonly recipientKeyAlgorithms: readonly AlgorithmId[];
    }
);

/** Transient proof response; it is never serialized in ActivationReceiptV1 or the license. */
export interface ActivationRecipientKeyProofV1 {
  readonly challenge: ActivationChallengeV1;
  readonly provedAt: IsoDateTime;
  readonly signature: JsonObject;
}

/** Fixed-purpose local signing request for activation-time recipient-key possession. */
export interface ActivationEnrollmentSigningRequest {
  readonly payload: Uint8Array;
  readonly domain: "MJKLIC:ACTIVATION-ENROLLMENT:V1\0";
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly allowExperimental?: boolean;
  readonly timestamp: IsoDateTime;
  readonly validUntil: IsoDateTime;
}

/** A local/non-exporting key provider used to produce the transient recipient proof. */
export interface ActivationEnrollmentSigningProvider {
  /** Sign the exact activation-enrollment statement with the recipient's local key handle and return a detached signature record. */
  signDetached(request: ActivationEnrollmentSigningRequest): Promise<JsonObject>;
}

/** Outcome of issuing an activation challenge, including the challenge or a seat-limit rejection. */
export type ActivationChallengeIssueResult =
  | { readonly status: "issued"; readonly challenge: ActivationChallengeV1 }
  | { readonly status: "seat-limit-exceeded" };

interface ActivationStateConsumptionRequestBase {
  readonly activationAuthority: ActivationAuthorityDescriptor;
  readonly challengeId: string;
  readonly activationId: string;
  readonly licenseId: LicenseId;
  readonly finalizedLicenseDigest: LicenseDigest;
  readonly issuerId: IssuerId;
  readonly subjectId: SubjectId;
  readonly recipientKeyFingerprint: KeyFingerprint;
  /** Algorithms used by the activation authority to sign ActivationReceiptV1. */
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly deviceKeyFingerprint?: KeyFingerprint;
  readonly activatedAt: IsoDateTime;
  readonly expiresAt?: IsoDateTime;
  readonly seatReference?: string;
  readonly activationScope?: string;
}

/** Exact receipt bindings presented for atomic challenge consumption and seat activation. */
export type ActivationStateConsumptionRequest = ActivationStateConsumptionRequestBase & (
  | { readonly recipientKeyEnrollment?: "pre-enrolled" }
  | {
      readonly recipientKeyEnrollment: "first-time";
      readonly recipientKeyBindingDigest: LicenseDigest;
      /** Exact recipient proof algorithm set persisted when the challenge was issued, canonically sorted. */
      readonly recipientKeyAlgorithms: readonly AlgorithmId[];
    }
);

/** Outcome of atomically consuming an activation challenge and updating its seat/activation state. */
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
 * Production implementations must use shared durable storage and atomic
 * transactions/unique constraints. A process-local set or mutex is not enough.
 */
export interface ActivationStateProvider {
  /**
   * Persist a high-entropy challenge and atomically reserve a configured seat.
   * First-time challenges must also persist enrollment mode, candidate
   * fingerprint, key-set digest, recipient algorithms, nonce, and context.
   * First-time expiry is at most 300 seconds and no later than license expiry.
   */
  issueChallenge(
    request: ActivationChallengeRequest,
  ): Promise<ActivationChallengeIssueResult>;

  /**
   * Atomically compare every persisted binding, consume the one-time challenge,
   * enforce activationId uniqueness, and commit its seat reservation. Exact
   * retries may return already-active only for the complete same activation tuple.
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
 * It verifies the trusted receipt signature, exact license/subject/key binding,
 * validity, and durable challenge/seat state.
 */
export interface ActivationReceiptVerifier {
  /** Verify the detached receipt signature and exact license, subject, key, validity, and activation-state bindings. */
  verify(
    receipt: ActivationReceiptV1,
    context: ActivationReceiptVerificationContext,
  ): Promise<ActivationReceiptVerificationResult>;
}
