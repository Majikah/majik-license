import type { EntitlementName, JsonValue, SubjectId } from "./common.js";

export type EntitlementScope =
  | { readonly kind: "license" }
  | { readonly kind: "subject"; readonly subjectId: SubjectId };

export interface EntitlementGrant {
  readonly name: EntitlementName;
  readonly scope: EntitlementScope;
  readonly value?: JsonValue;
  readonly quantity?: number;
  readonly unit?: string;
}

export interface EntitlementRequirement {
  readonly name: EntitlementName;
  readonly subjectId?: SubjectId;
  readonly minimumQuantity?: number;
}
