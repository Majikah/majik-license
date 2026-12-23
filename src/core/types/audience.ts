import type { AudienceId } from "./common.js";

/** Identifies an application or product that may consume a license. */
export interface AudienceDescriptor {
  readonly id: AudienceId;
  readonly displayName?: string;
}
/** Rule used when comparing the requested application audience with the signed audience list. */
export type AudiencePolicy = "exact" | "any-listed";
/** Trusted application audience supplied to verification. */
export interface AudienceContext {
  readonly expectedAudience: AudienceId;
  readonly policy?: AudiencePolicy;
}
