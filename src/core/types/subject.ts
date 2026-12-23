import type { JsonValue, SubjectId } from "./common.js";
import type { SubjectKeyBinding } from "./key.js";
import type { EntitlementGrant } from "./entitlement.js";

/** Application-defined identifier for a subject identity, such as an account reference. */
export interface SubjectIdentityDescriptor {
  readonly type: string;
  readonly value: string;
}

/** One person, account, or organization member receiving the license rights. */
export interface LicenseSubject {
  readonly subjectId: SubjectId;
  readonly identity?: SubjectIdentityDescriptor;
  readonly keyBindings?: readonly SubjectKeyBinding[];
  readonly acceptanceKeyBindingFingerprint?: string;
  readonly entitlements?: readonly EntitlementGrant[];
  readonly metadata?: Readonly<Record<string, JsonValue>>;
}

/** Authenticated subject identity supplied by the host during license checks. */
export interface SubjectContext {
  readonly subjectId: SubjectId;
  readonly identity?: SubjectIdentityDescriptor;
}
