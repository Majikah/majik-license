import { MajikLicenseConfigurationError, MajikLicenseVerificationError } from "../core/errors/index.js";
import type { VerificationOptions } from "../core/types/options.js";
import type { VerificationIssue } from "../core/types/result.js";
import { MajikLicense } from "../core/model/majik-license.js";
import type { VerificationResult } from "../core/types/result.js";
import type { LicenseVerificationInput, MajikLicenseVerifierPort } from "./types.js";
import type { SubjectSessionChallengeV1 } from "../core/types/subject-proof.js";
import type { DeviceProofChallengeV1, RequiredProofChallengesV1 } from "../core/types/device.js";

const PENDING_LICENSE_RESULT: VerificationResult = Object.freeze({
  valid: false,
  finalized: false,
  activationStatus: "required",
  usable: false,
  checks: Object.freeze({
    structure: true,
    version: true,
    "issuer-trust": "not-applicable" as const,
    "issuer-signature": "not-applicable" as const,
    "algorithm-policy": "not-applicable" as const,
    "recipient-acceptance": "not-applicable" as const,
    validity: "not-applicable" as const,
    audience: "not-applicable" as const,
    subject: "not-applicable" as const,
    constraints: "not-applicable" as const,
    seal: false,
    "finalization-attestation": false,
    activation: "not-applicable" as const,
    revocation: "not-applicable" as const,
    device: "not-applicable" as const,
    extensions: "not-applicable" as const,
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
      if (input instanceof MajikLicense && input.payload.activationPolicy.mode === "none") {
        return Promise.resolve(Object.freeze({
          ...PENDING_LICENSE_RESULT,
          activationStatus: "not-required" as const,
        }));
      }
      return Promise.resolve(PENDING_LICENSE_RESULT);
    }
    return this.#port.verifyDetailed(input, options);
  }

  createSubjectSessionChallenge(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<SubjectSessionChallengeV1> {
    if (typeof this.#port.createSubjectSessionChallenge !== "function") {
      throw new MajikLicenseConfigurationError(
        "Configured verifier does not support subject session challenge issuance",
      );
    }
    return this.#port.createSubjectSessionChallenge(input, options);
  }

  createDeviceProofChallenge(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<DeviceProofChallengeV1> {
    if (typeof this.#port.createDeviceProofChallenge !== "function") {
      throw new MajikLicenseConfigurationError(
        "Configured verifier does not support registered-device challenge issuance",
      );
    }
    return this.#port.createDeviceProofChallenge(input, options);
  }

  createRequiredProofChallenges(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<RequiredProofChallengesV1> {
    if (typeof this.#port.createRequiredProofChallenges !== "function") {
      throw new MajikLicenseConfigurationError(
        "Configured verifier does not support combined proof challenge issuance",
      );
    }
    return this.#port.createRequiredProofChallenges(input, options);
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
