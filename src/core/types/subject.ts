import type { JsonValue, SubjectId } from "./common.js";
import type { SubjectKeyBinding } from "./key.js";
import type { EntitlementGrant } from "./entitlement.js";

export interface SubjectIdentityDescriptor {
  readonly type: string;
  readonly value: string;
}

export interface LicenseSubject {
  readonly subjectId: SubjectId;
  readonly identity?: SubjectIdentityDescriptor;
  readonly keyBindings?: readonly SubjectKeyBinding[];
  readonly acceptanceKeyBindingFingerprint?: string;
  readonly entitlements?: readonly EntitlementGrant[];
  readonly metadata?: Readonly<Record<string, JsonValue>>;
}

export interface SubjectContext {
  readonly subjectId: SubjectId;
  readonly identity?: SubjectIdentityDescriptor;
}
