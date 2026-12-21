import type { MajikLicense } from "../core/model/majik-license.js";
import type { MajikLicenseDraft } from "../core/model/majik-license-draft.js";
import type { IssueOptions } from "../core/types/options.js";

export interface MajikLicenseIssuerPort {
  issue(draft: MajikLicenseDraft, options?: IssueOptions): Promise<MajikLicense>;
  collectAcceptance(currentPending: MajikLicense, recipientResponse: MajikLicense): Promise<MajikLicense>;
  finalize(pending: MajikLicense): Promise<MajikLicense>;
}
