import type { JsonValue, SubjectId } from "./common.js";

export type LicenseConstraint =
  | { readonly type: "max-devices"; readonly maximum: number; readonly subjectId?: SubjectId }
  | { readonly type: "minimum-version"; readonly version: string }
  | { readonly type: "maximum-version"; readonly version: string }
  | { readonly type: "region-allowlist"; readonly regions: readonly string[] }
  | { readonly type: "custom"; readonly namespace: string; readonly value: JsonValue };

export interface ConstraintContext {
  readonly applicationVersion?: string;
  readonly region?: string;
  readonly deviceCount?: number;
  readonly subjectId?: SubjectId;
}
