import type { IsoDateTime, JsonObject, KeyFingerprint } from "./common.js";

export interface LicenseDigest {
  readonly algorithm: string;
  readonly value: string;
}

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

export interface FinalizationAttestationV1 {
  readonly statement: MajikLicenseFinalizationStatementV1;
  readonly issuerSignature: JsonObject;
}

export interface LicenseProofBundleV1 {
  readonly signatureEnvelope: MajikSignatureEnvelopeV2Data;
  readonly finalizationAttestation?: FinalizationAttestationV1;
}
