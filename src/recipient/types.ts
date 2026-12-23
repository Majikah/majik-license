import type { MajikLicense } from "../core/model/majik-license.js";
import type { SubjectId } from "../core/types/common.js";
import type { MajikKeyProvider } from "../adapters/majik-key/types.js";

export interface RecipientAcceptOptions {
  readonly subjectId: SubjectId;
  /** Application identifier; the issuer-signed audience must include this exact value. */
  readonly audience: string;
  readonly keyProvider: MajikKeyProvider;
  readonly acceptedAt?: string;
}

export interface MajikLicenseRecipientPort {
  /** Verify issuer trust and pending policy, then append the authenticated subject's designated acceptance signature. */
  accept(pending: MajikLicense, options: RecipientAcceptOptions): Promise<MajikLicense>;
}
