import type { JsonValue } from "./common.js";

export interface LicenseExtension {
  readonly namespace: string;
  readonly critical: boolean;
  readonly value: JsonValue;
}
