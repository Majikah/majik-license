import type { MajikSignatureEnvelopeV2Data, MajikLicenseFinalizationStatementV1 } from "../../core/types/proofs.js";
import type { JsonObject } from "../../core/types/common.js";

export interface ResolveSignatureAlgorithmsRequest {
  readonly requested?: readonly string[];
  readonly allowExperimental?: boolean;
}

export interface ResolvedSignatureAlgorithms {
  readonly algorithmIds: readonly string[];
  readonly profileName?: string;
}

export interface MajikSignatureSignRequest {
  readonly payload: Uint8Array;
  readonly domain: string;
  readonly requiredAlgorithms: readonly string[];
  readonly signerAllowlist: readonly string[];
  readonly validUntil?: string;
}

export interface MajikSignatureVerifyRequest {
  readonly envelope: MajikSignatureEnvelopeV2Data;
  readonly payload: Uint8Array;
  readonly domain: string;
  readonly requiredAlgorithms: readonly string[];
  readonly now?: string;
}

export interface MajikSignatureSealResult {
  readonly envelope: MajikSignatureEnvelopeV2Data;
  readonly sealHash: string;
  readonly sealTimestamp: string;
  readonly sealedBy: string;
}

export interface MajikSignatureAdapter {
  resolveAlgorithms(request: ResolveSignatureAlgorithmsRequest): ResolvedSignatureAlgorithms;
  sign(request: MajikSignatureSignRequest): Promise<MajikSignatureEnvelopeV2Data>;
  appendSignature(envelope: MajikSignatureEnvelopeV2Data, request: MajikSignatureSignRequest): Promise<MajikSignatureEnvelopeV2Data>;
  verify(request: MajikSignatureVerifyRequest): Promise<boolean>;
  seal(envelope: MajikSignatureEnvelopeV2Data, signerId: string): Promise<MajikSignatureSealResult>;
  verifySeal(envelope: MajikSignatureEnvelopeV2Data): Promise<boolean>;
  signFinalization(statement: MajikLicenseFinalizationStatementV1, requiredAlgorithms: readonly string[], validUntil?: string): Promise<JsonObject>;
}
