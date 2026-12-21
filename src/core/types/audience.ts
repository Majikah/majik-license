import type { AudienceId } from "./common.js";

export interface AudienceDescriptor {
  readonly id: AudienceId;
  readonly displayName?: string;
}
export type AudiencePolicy = "exact" | "any-listed";
export interface AudienceContext {
  readonly expectedAudience: AudienceId;
  readonly policy?: AudiencePolicy;
}
