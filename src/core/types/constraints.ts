import type { JsonValue, SubjectId } from "./common.js";

/** Issuer-signed usage condition such as a device limit, app-version range, region allowlist, or namespaced custom rule. */
export type LicenseConstraint =
  | { readonly type: "max-devices"; readonly maximum: number; readonly subjectId?: SubjectId }
  | { readonly type: "minimum-version"; readonly version: string }
  | { readonly type: "maximum-version"; readonly version: string }
  | { readonly type: "region-allowlist"; readonly regions: readonly string[] }
  | { readonly type: "custom"; readonly namespace: string; readonly value: JsonValue };

/** Trusted host context used when evaluating signed license constraints. */
export interface ConstraintContext {
  readonly applicationVersion?: string;
  readonly region?: string;
  readonly deviceCount?: number;
  readonly subjectId?: SubjectId;
}
