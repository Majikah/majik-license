import type { LicenseLimits } from "../limits.js";
import type { LicenseLifecycleState } from "../types/document.js";
import { validateLicenseDocumentV1 } from "../validation/document-validator.js";
import { MajikLicense as MajikLicenseDocumentV1 } from "../model/majik-license.js";

/** Bounded structural summary of a V1 document; it explicitly carries no verification or trust claim. */
export interface LicenseDocumentInspection {
  readonly format: "MJKLIC";
  readonly protocolDescriptor: Readonly<{
    protocolVersion: number;
    payloadSchemaVersion: number;
    containerVersion: number;
  }>;
  readonly licenseId: string;
  readonly issuerId: string;
  readonly audience: readonly string[];
  readonly subjectCount: number;
  readonly entitlementCount: number;
  readonly lifecycleState: LicenseLifecycleState;
  /** Inspection is structural; only MajikLicenseVerifier can establish trust/usability. */
  readonly verificationStatus: "unverified";
}

/** Inspect structural metadata only; never represents the document as trusted or usable. */
export function inspectLicenseDocumentV1(
  input: unknown,
  limits: Partial<LicenseLimits> = {},
): LicenseDocumentInspection {
  const source = input instanceof MajikLicenseDocumentV1 ? input.toJSON() : input;
  const document = validateLicenseDocumentV1(source, limits);
  return Object.freeze({
    format: document.format,
    protocolDescriptor: Object.freeze({
      protocolVersion: document.protocolVersion,
      payloadSchemaVersion: document.payload.schemaVersion,
      containerVersion: document.containerVersion,
    }),
    licenseId: document.payload.licenseId,
    issuerId: document.payload.issuer.issuerId,
    audience: document.payload.audience,
    subjectCount: document.payload.subjects.length,
    entitlementCount: document.payload.entitlements.length,
    lifecycleState: document.proofs.finalizationAttestation ? "finalized" : "pending",
    verificationStatus: "unverified",
  });
}
