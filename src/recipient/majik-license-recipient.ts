import { MajikLicenseAuthorizationError } from "../core/errors/index.js";
import type { MajikLicense } from "../core/model/majik-license.js";
import type { RecipientAcceptOptions, MajikLicenseRecipientPort } from "./types.js";

/** Recipient-side acceptance facade; key operations stay inside a local provider. */
export class MajikLicenseRecipient {
  readonly #port: MajikLicenseRecipientPort;

  /** Create the recipient facade around a configured recipient lifecycle service. */
  constructor(port: MajikLicenseRecipientPort) {
    this.#port = port;
    Object.freeze(this);
  }

  /** Verify the pending license and append the authenticated subject's designated acceptance signature. */
  accept(pending: MajikLicense, options: RecipientAcceptOptions): Promise<MajikLicense> {
    if (pending.isFinalized) throw new MajikLicenseAuthorizationError("A finalized license cannot accept additional signatures");
    if (pending.payload.acceptancePolicy.mode === "none") {
      throw new MajikLicenseAuthorizationError("This license does not request recipient acceptance");
    }
    if (!options?.subjectId || !options.keyProvider ||
        typeof options.audience !== "string" || options.audience.length === 0 ||
        options.audience.trim() !== options.audience) {
      throw new MajikLicenseAuthorizationError("Recipient acceptance requires an authenticated subject context and local key provider");
    }
    if (!pending.payload.audience.includes(options.audience)) {
      throw new MajikLicenseAuthorizationError("The license is not issued for the requested application audience");
    }
    const subject = pending.payload.subjects.find((candidate) => candidate.subjectId === options.subjectId);
    if (!subject || !subject.acceptanceKeyBindingFingerprint) {
      throw new MajikLicenseAuthorizationError("The subject is not eligible to accept this license");
    }
    const binding = subject.keyBindings?.find((candidate) => candidate.fingerprint === subject.acceptanceKeyBindingFingerprint);
    if (!binding) {
      throw new MajikLicenseAuthorizationError("The designated acceptance key binding is missing");
    }
    return this.#port.accept(pending, options);
  }
}
