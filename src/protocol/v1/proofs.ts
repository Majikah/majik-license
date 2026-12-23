export type {
  RecipientAcceptanceStatementV1,
  MajikLicenseFinalizationStatementV1,
  FinalizationAttestationV1,
  LicenseProofBundleV1,
} from "../../core/types/proofs.js";

/** Purpose label used in V1 recipient acceptance statements. */
export const RECIPIENT_ACCEPTANCE_PURPOSE = "accept-license" as const;
/** Purpose label used when an issuer attests to license finalization. */
export const FINALIZATION_PURPOSE = "finalize-license" as const;
