import type { LicenseLimits } from "../../core/limits.js";

/** Strict JSON is secondary interchange/debug representation, not the signed binary form. */
export interface StrictJsonCodec {
  decode(text: string, limits: LicenseLimits): unknown;
  encode(value: unknown): string;
}
