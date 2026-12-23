import type { MajikLicense } from "../core/model/majik-license.js";
import type { MajikLicenseDraft } from "../core/model/majik-license-draft.js";
import type { IssueOptions } from "../core/types/options.js";
import type { KeyFingerprint, SubjectId } from "../core/types/common.js";
import type { SubjectEnrollmentChallengeV1 } from "../core/types/subject-enrollment.js";
import type {
  GeneratedRecipientKeyIssueResult,
  RecipientKeyProvisioningProvider,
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
}

export interface MajikLicenseIssuerPort {
  /** Create the issuer-signed license document from a validated draft and optional signature/enrollment policy. */
  issue(draft: MajikLicenseDraft, options?: IssueOptions): Promise<MajikLicense>;
  /** Issue a short-lived issuer-bound challenge for one subject key when enrollment support is configured. */
  createSubjectEnrollmentChallenge?(
    draft: MajikLicenseDraft,
    options: CreateSubjectEnrollmentChallengeOptions,
  ): Promise<SubjectEnrollmentChallengeV1>;
  /** Generate, prove, enroll, and issue a license for one subject through an explicitly supplied provisioning provider. */
  issueWithGeneratedRecipientKey(
    draft: MajikLicenseDraft,
    options: IssueWithGeneratedRecipientKeyOptions,
  ): Promise<GeneratedRecipientKeyIssueResult>;
  /** Verify the recipient response and add exactly one eligible acceptance record to the latest pending document. */
  collectAcceptance(currentPending: MajikLicense, recipientResponse: MajikLicense): Promise<MajikLicense>;
  /** Finalize the pending document only after its signed acceptance policy is satisfied. */
  finalize(pending: MajikLicense): Promise<MajikLicense>;
}
