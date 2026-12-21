import type { LicensePayloadV1 } from "./payload.js";
import type { LicenseProofBundleV1 } from "./proofs.js";

export interface MjklicDocumentV1 {
  readonly format: "MJKLIC";
  readonly protocolVersion: 1;
  readonly containerVersion: 1;
  readonly payload: LicensePayloadV1;
  readonly proofs: LicenseProofBundleV1;
}

export type LicenseLifecycleState = "pending" | "finalized";
export type LicenseDocumentInput = MjklicDocumentV1 | Uint8Array | string;
