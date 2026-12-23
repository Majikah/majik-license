import type { DeviceProofRequest } from "../core/types/device.js";
import type { JsonObject } from "../core/types/common.js";
import type { AlgorithmId } from "../core/types/algorithm.js";
import type { IsoDateTime } from "../core/types/common.js";

/** @deprecated Use DeviceProofV1 with DeviceKeyRegistryProvider and DeviceProofStateProvider. */
export interface DeviceProofVerificationRequest {
  readonly challenge: DeviceProofRequest;
  readonly proof: Uint8Array;
  readonly expectedFingerprint?: string;
}

/** @deprecated The registered-key verifier now verifies detached V2 records directly. */
export interface DeviceProofVerifier {
  /** Legacy verification contract for opaque device proof bytes; use the V1 detached-signature flow instead. */
  verify(request: DeviceProofVerificationRequest): Promise<boolean>;
}


/** Local platform/key-handle capability for signing canonical device statements. */
export interface DeviceProofSigningRequest {
  readonly payload: Uint8Array;
  readonly domain: "MJKLIC:DEVICE-SESSION:V1\0";
  readonly requiredAlgorithms: readonly AlgorithmId[];
  /** Must match the verifier's explicit experimental-algorithm opt-in. */
  readonly allowExperimental?: boolean;
  readonly timestamp: IsoDateTime;
  readonly validUntil: IsoDateTime;
}

/**
 * A platform adapter may use a non-exportable device key and must return a
 * detached signature record without exposing private key material.
 */
export interface DeviceProofSigningProvider {
  /** Sign the canonical device-session statement through a local or non-exportable device key. */
  signDetached(request: DeviceProofSigningRequest): Promise<JsonObject>;
}
