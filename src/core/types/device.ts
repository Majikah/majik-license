import type { KeyFingerprint } from "./common.js";

export type DeviceBindingPolicy =
  | { readonly mode: "none" }
  | { readonly mode: "registered-key"; readonly required: true; readonly allowedFingerprints?: readonly KeyFingerprint[] };

export interface DeviceProofRequest {
  readonly licenseId: string;
  readonly subjectId: string;
  readonly challengeId: string;
  readonly nonce: Uint8Array;
  readonly expiresAt: string;
  readonly purpose: "license-activation" | "license-session";
}

export interface DeviceProofProvider {
  prove(request: DeviceProofRequest): Promise<Uint8Array>;
}
