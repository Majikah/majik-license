import type { EntitlementName, JsonValue, SubjectId } from "./common.js";

/** Defines whether an entitlement applies to the entire license or to one named subject. */
export type EntitlementScope =
  | { readonly kind: "license" }
  | { readonly kind: "subject"; readonly subjectId: SubjectId };

/** One feature or usage right granted by the issuer, optionally with a value, quantity, and unit. */
export interface EntitlementGrant {
  readonly name: EntitlementName;
  readonly scope: EntitlementScope;
  readonly value?: JsonValue;
  readonly quantity?: number;
  readonly unit?: string;
}

/** Feature requirement that a runtime check must find in the verified license for the requested subject. */
export interface EntitlementRequirement {
  readonly name: EntitlementName;
  readonly subjectId?: SubjectId;
  readonly minimumQuantity?: number;
}
