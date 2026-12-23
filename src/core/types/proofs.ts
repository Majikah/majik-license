import type { IsoDateTime, JsonObject, KeyFingerprint } from "./common.js";

/** Algorithm and encoded digest value used to bind protocol statements to exact bytes or structures. */
export interface LicenseDigest {
  readonly algorithm: string;
  readonly value: string;
}

/** Purpose-specific statement a subject signs to accept the exact issuer-signed grant. */
export interface RecipientAcceptanceStatementV1 {
  readonly protocolVersion: 1;
  readonly payloadSchemaVersion: 1;
  readonly containerVersion: 1;
  readonly purpose: "accept-license";
  readonly licenseId: string;
  readonly issuerId: string;
  readonly issuerKeyId: string;
  readonly payloadDigest: LicenseDigest;
  readonly audience: readonly string[];
  readonly subjectId: string;
  readonly subjectKeyFingerprint: KeyFingerprint;
  readonly requiredAlgorithms: readonly string[];
  readonly acceptedAt: IsoDateTime;
}

/** JSON-normalized V2 envelope; the CBOR wire mapper handles byte-string conversion. */
export interface MajikSignatureEnvelopeV2Data extends JsonObject {
  readonly version: 2;
}

/** Issuer-signed statement binding finalization to the exact payload and sealed signature envelope. */
export interface MajikLicenseFinalizationStatementV1 {
  readonly protocolVersion: 1;
  readonly payloadSchemaVersion: 1;
  readonly containerVersion: 1;
  readonly licenseId: string;
  readonly issuerId: string;
  readonly payloadDigest: LicenseDigest;
  readonly sealedEnvelopeDigest: LicenseDigest;
  readonly sealHash: LicenseDigest;
  readonly sealTimestamp: IsoDateTime;
  readonly sealedBy: string;
  readonly requiredAlgorithms: readonly string[];
  readonly finalizedAt: IsoDateTime;
}

/** Detached issuer signature proving that the exact license envelope was finalized. */
export interface FinalizationAttestationV1 {
  readonly statement: MajikLicenseFinalizationStatementV1;
  readonly issuerSignature: JsonObject;
}

/** Cryptographic envelope and optional finalization attestation carried alongside the signed payload. */
export interface LicenseProofBundleV1 {
  readonly signatureEnvelope: MajikSignatureEnvelopeV2Data;
  readonly finalizationAttestation?: FinalizationAttestationV1;
}
