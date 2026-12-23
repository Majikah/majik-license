/** Logical lifecycle states; these labels never replace cryptographic verification. */
export const LICENSE_LIFECYCLE_STATES = Object.freeze([
  "draft",
  "pending",
  "ready-to-finalize",
  "finalized",
  "verified-usable",
] as const);

  /** Lifecycle state labels used by SDK workflows and their typed results. */
export type LicenseWorkflowState = typeof LICENSE_LIFECYCLE_STATES[number];
