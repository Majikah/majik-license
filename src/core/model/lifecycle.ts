import type { LicenseLifecycleState } from "../types/document.js";

/** Logical lifecycle states; these labels never replace cryptographic verification. */
export const LICENSE_LIFECYCLE_STATES = Object.freeze([
  "draft",
  "pending",
  "ready-to-finalize",
  "finalized",
  "verified-usable",
] as const);

export type LicenseWorkflowState = typeof LICENSE_LIFECYCLE_STATES[number];
export type { LicenseLifecycleState };
