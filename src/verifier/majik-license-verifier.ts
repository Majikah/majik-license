import { MajikLicenseVerificationError } from "../core/errors/index.js";
import type { VerificationOptions } from "../core/types/options.js";
import type { VerificationResult } from "../core/types/result.js";
import type { LicenseVerificationInput, MajikLicenseVerifierPort } from "./types.js";

/** Standalone verifier facade configured with independent issuer trust and policy providers. */
export class MajikLicenseVerifier {
  readonly #port: MajikLicenseVerifierPort;

  constructor(port: MajikLicenseVerifierPort) {
    this.#port = port;
    Object.freeze(this);
  }

  verifyDetailed(input: LicenseVerificationInput, options?: VerificationOptions): Promise<VerificationResult> {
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
