import type { LicensePayloadV1 } from "./payload.js";
import type { LicenseProofBundleV1 } from "./proofs.js";
import type { LicenseMetadata } from "./license-metadata.js";

/** Outer MJKLIC V1 document containing signed payload claims, cryptographic proofs, and optional unsigned display metadata. */
export interface MjklicDocumentV1 {
  readonly format: "MJKLIC";
  readonly protocolVersion: 1;
  readonly containerVersion: 1;
  readonly payload: LicensePayloadV1;
  readonly proofs: LicenseProofBundleV1;
  /** Unsigned, replaceable presentation data; excluded from every authenticated scope. */
  readonly metadata?: LicenseMetadata;
}

/** Indicates whether a license is pending recipient acceptance or finalized by its issuer. */
export type LicenseLifecycleState = "pending" | "finalized";
/** Supported input representations accepted by document parsing APIs. */
export type LicenseDocumentInput = MjklicDocumentV1 | Uint8Array | string;
