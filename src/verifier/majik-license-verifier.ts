import { MajikLicenseVerificationError } from "../core/errors/index.js";
import type { VerificationOptions } from "../core/types/options.js";
import type { VerificationCheck, VerificationIssue } from "../core/types/result.js";
import { MajikLicense } from "../core/model/majik-license.js";
import type { VerificationResult } from "../core/types/result.js";
import type { LicenseVerificationInput, MajikLicenseVerifierPort } from "./types.js";

const PENDING_LICENSE_RESULT: VerificationResult = Object.freeze({
  valid: false,
  finalized: false,
  checks: Object.freeze({
    structure: true,
    version: true,
    "issuer-trust": "not-applicable",
    "issuer-signature": "not-applicable",
    "algorithm-policy": "not-applicable",
    "recipient-acceptance": "not-applicable",
    validity: "not-applicable",
    audience: "not-applicable",
    subject: "not-applicable",
    constraints: "not-applicable",
    seal: false,
    "finalization-attestation": false,
    revocation: "not-applicable",
    device: "not-applicable",
  }),
  issues: Object.freeze([Object.freeze({
    code: "LICENSE_PENDING",
    message: "An unfinalized pending license is never usable.",
    check: "finalization-attestation",
  }) as VerificationIssue]),
});

/** Standalone verifier facade configured with independent issuer trust and policy providers. */
export class MajikLicenseVerifier {
  readonly #port: MajikLicenseVerifierPort;

  constructor(port: MajikLicenseVerifierPort) {
    this.#port = port;
    Object.freeze(this);
  }

  verifyDetailed(input: LicenseVerificationInput, options?: VerificationOptions): Promise<VerificationResult> {
    // Structural pending state is an unconditional no-go. The cryptographic
    // verifier remains responsible for authenticating finalized attestations.
    if (input instanceof MajikLicense && input.isPending) {
      return Promise.resolve(PENDING_LICENSE_RESULT);
    }
    return this.#port.verifyDetailed(input, options);
  }

  async verify(input: LicenseVerificationInput, options?: VerificationOptions): Promise<boolean> {
    const result = await this.verifyDetailed(input, options);
    return result.valid;
  }

  async verifyOrThrow(input: LicenseVerificationInput, options?: VerificationOptions): Promise<void> {
    const result = await this.verifyDetailed(input, options);
    if (!result.valid) throw new MajikLicenseVerificationError(result);
  }
}
