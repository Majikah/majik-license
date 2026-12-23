import type { MajikLicense } from "../core/model/majik-license.js";
import type { MajikLicenseDraft } from "../core/model/majik-license-draft.js";
import type { IssueOptions } from "../core/types/options.js";
import type { KeyFingerprint, SubjectId } from "../core/types/common.js";
import type { SubjectEnrollmentChallengeV1 } from "../core/types/subject-enrollment.js";
import type {
  GeneratedRecipientKeyIssueResult,
  RecipientKeyProvisioningProvider,
  RecipientKeyRecoveryProfileRequest,
} from "../provisioning/types.js";

export interface CreateSubjectEnrollmentChallengeOptions extends Omit<IssueOptions, "subjectEnrollmentProofs"> {
  /** Subject ID resolved by the publisher's authenticated account context. */
  readonly subjectId: SubjectId;
  readonly keyFingerprint: KeyFingerprint;
}

export interface IssueWithGeneratedRecipientKeyOptions extends IssueOptions {
  /** The single subject whose Majik Key is generated for this issuance. */
  readonly subjectId: SubjectId;
  /** Explicit secret-bearing capability; never added to MajikKeyProvider. */
  readonly recipientKeyProvisioner: RecipientKeyProvisioningProvider;
  /** Optional recovery-profile selection; the provider remains authoritative for actual semantics. */
  readonly recoveryProfile?: RecipientKeyRecoveryProfileRequest;
}

export interface MajikLicenseIssuerPort {
  issue(draft: MajikLicenseDraft, options?: IssueOptions): Promise<MajikLicense>;
  createSubjectEnrollmentChallenge?(
    draft: MajikLicenseDraft,
    options: CreateSubjectEnrollmentChallengeOptions,
  ): Promise<SubjectEnrollmentChallengeV1>;
  issueWithGeneratedRecipientKey(
    draft: MajikLicenseDraft,
    options: IssueWithGeneratedRecipientKeyOptions,
  ): Promise<GeneratedRecipientKeyIssueResult>;
  collectAcceptance(currentPending: MajikLicense, recipientResponse: MajikLicense): Promise<MajikLicense>;
  finalize(pending: MajikLicense): Promise<MajikLicense>;
}
