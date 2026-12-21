import { MajikLicenseAuthorizationError } from "../core/errors/index.js";
import type { MajikLicense } from "../core/model/majik-license.js";
import type { RecipientAcceptOptions, MajikLicenseRecipientPort } from "./types.js";

/** Recipient-side acceptance facade; key operations stay inside a local provider. */
export class MajikLicenseRecipient {
  readonly #port: MajikLicenseRecipientPort;

  constructor(port: MajikLicenseRecipientPort) {
    this.#port = port;
    Object.freeze(this);
  }

  accept(pending: MajikLicense, options: RecipientAcceptOptions): Promise<MajikLicense> {
    if (pending.isFinalized) throw new MajikLicenseAuthorizationError("A finalized license cannot accept additional signatures");
    if (!options.subjectId || !options.keyProvider) throw new MajikLicenseAuthorizationError("Recipient acceptance requires an authenticated subject context and local key provider");
    return this.#port.accept(pending, options);
  }
}
