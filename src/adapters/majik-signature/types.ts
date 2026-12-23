import type { MajikSignatureEnvelopeV2Data, MajikLicenseFinalizationStatementV1 } from "../../core/types/proofs.js";
import type { JsonObject } from "../../core/types/common.js";
import type { SignerDescriptor } from "../../core/types/key.js";

/** Requested algorithm set and optional explicit permission to use experimental algorithms. */
export interface ResolveSignatureAlgorithmsRequest {
  readonly requested?: readonly string[];
  readonly allowExperimental?: boolean;
}

/** Normalized algorithm identifiers selected from the installed Majik Signature registry. */
export interface ResolvedSignatureAlgorithms {
  readonly algorithmIds: readonly string[];
  readonly profileName?: string;
}

/** Issuer signing request containing canonical payload bytes, purpose domain, algorithm set, signer allowlist, and timestamps. */
export interface MajikSignatureSignRequest {
  readonly payload: Uint8Array;
  /** A protocol-purpose domain ending in the NUL separator. */
  readonly domain: string;
  readonly requiredAlgorithms: readonly string[];
  /** Complete public descriptors, not signer IDs alone. */
  readonly signerAllowlist: readonly SignerDescriptor[];
  readonly timestamp?: string;
  readonly validUntil?: string;
  readonly allowExperimental?: boolean;
}

/** Envelope verification request using independently trusted signer public keys and exact protocol context. */
export interface MajikSignatureVerifyRequest {
  readonly envelope: MajikSignatureEnvelopeV2Data;
  readonly payload: Uint8Array;
  readonly domain: string;
  readonly requiredAlgorithms: readonly string[];
  readonly expectedSigner: SignerDescriptor;
  /** Experimental verification algorithms require explicit verifier opt-in. */
  readonly allowExperimental?: boolean;
  readonly expectedTimestamp?: string;
  readonly now?: string;
}

/** Sign one detached purpose-specific V2 record with the adapter's local key. */
export interface MajikSignatureDetachedSignRequest {
  readonly payload: Uint8Array;
  readonly domain: string;
  readonly requiredAlgorithms: readonly string[];
  readonly timestamp: string;
  readonly validUntil?: string;
  readonly allowExperimental?: boolean;
}

/** Result returned after sealing an envelope, including the seal identity and timestamp. */
export interface MajikSignatureSealResult {
  readonly envelope: MajikSignatureEnvelopeV2Data;
  readonly sealHash: string;
  readonly sealTimestamp: string;
  readonly sealedBy: string;
}


/** Verify a detached V2 record, such as the issuer's finalization attestation. */
export interface MajikSignatureDetachedVerifyRequest {
  readonly record: JsonObject;
  readonly payload: Uint8Array;
  readonly domain: string;
  readonly requiredAlgorithms: readonly string[];
  readonly expectedSigner: SignerDescriptor;
  readonly allowExperimental?: boolean;
  readonly expectedTimestamp: string;
  /** Compared exactly, including undefined, with the record's validUntil. */
  readonly expectedValidUntil?: string;
  readonly now?: string;
}

/** Cryptographic port for resolving algorithms, creating and verifying signature records, sealing envelopes, and signing finalization attestations. */
export interface MajikSignatureAdapter {
  /** Resolve a requested algorithm set and report the normalized supported profile. */
  resolveAlgorithms(request: ResolveSignatureAlgorithmsRequest): ResolvedSignatureAlgorithms;
  /** Create the initial issuer signature envelope over the canonical domain-separated payload. */
  sign(request: MajikSignatureSignRequest): Promise<MajikSignatureEnvelopeV2Data>;
  /** Append one policy-authorized signature to an existing unsealed envelope. */
  appendSignature(envelope: MajikSignatureEnvelopeV2Data, request: MajikSignatureSignRequest): Promise<MajikSignatureEnvelopeV2Data>;
  /** Verify one role-specific record; finalized-envelope seals must be checked separately with verifySeal(). */
  verify(request: MajikSignatureVerifyRequest): Promise<boolean>;
  /** Sign a separate purpose-specific record without creating or modifying a license envelope. */
  signDetached?(request: MajikSignatureDetachedSignRequest): Promise<JsonObject>;
  /** Verify a separate signed record that is not embedded in the envelope. */
  verifyDetached?(request: MajikSignatureDetachedVerifyRequest): Promise<boolean>;
  /** Seal a completed signature envelope under the issuer identity. */
  seal(envelope: MajikSignatureEnvelopeV2Data, signerId: string): Promise<MajikSignatureSealResult>;
  /** Verify the integrity seal independently of the signature records. */
  verifySeal(envelope: MajikSignatureEnvelopeV2Data): Promise<boolean>;
  /** Sign the detached finalization statement that commits to the exact sealed envelope. */
  signFinalization(
    statement: MajikLicenseFinalizationStatementV1,
    requiredAlgorithms: readonly string[],
    validUntil?: string,
    allowExperimental?: boolean,
  ): Promise<JsonObject>;
}
