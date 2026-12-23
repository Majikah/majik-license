import type { LicenseId } from "./common.js";
import type { IssuerDescriptor } from "./issuer.js";
import type { LicenseSubject } from "./subject.js";
import type { EntitlementGrant } from "./entitlement.js";
import type { LicenseConstraint } from "./constraints.js";
import type { LicenseValidity } from "./validity.js";
import type { RecipientAcceptancePolicy, SubjectProofPolicy } from "./acceptance.js";
import type { LicenseActivationPolicyV1 } from "./activation.js";
import type { DeviceBindingPolicy } from "./device.js";
import type { LicenseRelationship, RevocationReference } from "./revocation.js";
import type { LicenseExtension } from "./extensions.js";

/** Issuer-authenticated MJKLIC V1 claims describing the grant, its subjects, entitlements, validity, and signed policies. */
export interface LicensePayloadV1 {
  readonly schema: "MJKLIC-PAYLOAD";
  readonly schemaVersion: 1;
  readonly licenseId: LicenseId;
  readonly issuer: IssuerDescriptor;
  readonly audience: readonly string[];
  readonly subjects: readonly LicenseSubject[];
  readonly entitlements: readonly EntitlementGrant[];
  readonly constraints?: readonly LicenseConstraint[];
  readonly validity: LicenseValidity;
  readonly acceptancePolicy: RecipientAcceptancePolicy;
  /** Explicit issuer-controlled activation gate; required in MJKLIC V1. */
  readonly activationPolicy: LicenseActivationPolicyV1;
  readonly subjectProofPolicy?: SubjectProofPolicy;
  readonly deviceBindingPolicy?: DeviceBindingPolicy;
  readonly revocation?: RevocationReference;
  /** Each relationship is issuer-signed; amendments never mutate a prior finalized license. */
  readonly relationships?: readonly LicenseRelationship[];
  readonly extensions?: readonly LicenseExtension[];
}
