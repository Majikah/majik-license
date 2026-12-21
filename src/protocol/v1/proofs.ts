export type {
  RecipientAcceptanceStatementV1,
  MajikLicenseFinalizationStatementV1,
  FinalizationAttestationV1,
  LicenseProofBundleV1,
} from "../../core/types/proofs.js";

export const RECIPIENT_ACCEPTANCE_PURPOSE = "accept-license" as const;
export const FINALIZATION_PURPOSE = "finalize-license" as const;
