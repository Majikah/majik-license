import type { DeviceProofRequest, DeviceProofProvider } from "../core/types/device.js";

export interface DeviceProofVerificationRequest {
  readonly challenge: DeviceProofRequest;
  readonly proof: Uint8Array;
  readonly expectedFingerprint?: string;
}

export interface DeviceProofVerifier {
  verify(request: DeviceProofVerificationRequest): Promise<boolean>;
}

export type { DeviceProofProvider, DeviceProofRequest };
