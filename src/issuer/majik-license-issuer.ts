import { MajikLicenseAuthorizationError, MajikLicenseInputError } from "../core/errors/index.js";
import { MajikLicenseDraft } from "../core/model/majik-license-draft.js";
import type { MajikLicense } from "../core/model/majik-license.js";
import type { IssueOptions } from "../core/types/options.js";
import type { MajikLicenseIssuerPort } from "./types.js";

/** Issuer boundary; concrete cryptographic orchestration is supplied by the V1 protocol service. */
export class MajikLicenseIssuer {
  readonly #port: MajikLicenseIssuerPort;

  constructor(port: MajikLicenseIssuerPort) {
    this.#port = port;
    Object.freeze(this);
  }

  issue(draft: MajikLicenseDraft, options?: IssueOptions): Promise<MajikLicense> {
    if (!(draft instanceof MajikLicenseDraft)) throw new MajikLicenseInputError("issue requires a MajikLicenseDraft created by the factory");
    return this.#port.issue(draft, options);
  }

  collectAcceptance(currentPending: MajikLicense, recipientResponse: MajikLicense): Promise<MajikLicense> {
    if (currentPending.isFinalized) throw new MajikLicenseAuthorizationError("Cannot collect acceptance into a finalized license");
    if (recipientResponse.isFinalized) throw new MajikLicenseAuthorizationError("Recipient response must be an unsealed pending license");
    if (currentPending.payload.licenseId !== recipientResponse.payload.licenseId) {
      throw new MajikLicenseAuthorizationError("Recipient response belongs to a different license");
    }
    return this.#port.collectAcceptance(currentPending, recipientResponse);
  }

  finalize(pending: MajikLicense): Promise<MajikLicense> {
    if (pending.isFinalized) throw new MajikLicenseAuthorizationError("License is already finalized");
    return this.#port.finalize(pending);
  }
}
