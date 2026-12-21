import type { LicenseLimits } from "../../core/limits.js";

export interface StrictJsonDecodeOptions {
  readonly limits: LicenseLimits;
  readonly rejectDuplicateObjectKeys: true;
  readonly rejectPrototypeSensitiveKeys: true;
}

/** Strict JSON is secondary interchange/debug representation, not the signed binary form. */
export interface StrictJsonCodec {
  decode(text: string, options: StrictJsonDecodeOptions): unknown;
  encode(value: unknown): string;
}
