import type { LicenseDocumentInput, MjklicDocumentV1 } from "../core/types/document.js";
import type { VerificationOptions } from "../core/types/options.js";
import type { VerificationResult } from "../core/types/result.js";
import type { MajikLicense } from "../core/model/majik-license.js";
import type { SubjectSessionChallengeV1 } from "../core/types/subject-proof.js";
import type { DeviceProofChallengeV1, RequiredProofChallengesV1 } from "../core/types/device.js";

export type LicenseVerificationInput = MajikLicense | MjklicDocumentV1 | Uint8Array;

export interface MajikLicenseVerifierPort {
  /** Verify the input and return each check, issue, activation status, finalization state, and usability. */
  verifyDetailed(input: LicenseVerificationInput, options?: VerificationOptions): Promise<VerificationResult>;
  /** Issue a fresh subject-session proof challenge when the license policy and host state provider allow it. */
  createSubjectSessionChallenge?(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<SubjectSessionChallengeV1>;
  /** Issue a fresh registered-device proof challenge when the policy and device providers allow it. */
  createDeviceProofChallenge?(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<DeviceProofChallengeV1>;
  /** Prepare all subject-session and device challenges required for the supplied license context. */
  createRequiredProofChallenges?(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<RequiredProofChallengesV1>;
}
