import type { LicenseDocumentInput, MjklicDocumentV1 } from "../core/types/document.js";
import type { VerificationOptions } from "../core/types/options.js";
import type { VerificationResult } from "../core/types/result.js";
import type { MajikLicense } from "../core/model/majik-license.js";
import type { SubjectSessionChallengeV1 } from "../core/types/subject-proof.js";
import type { DeviceProofChallengeV1, RequiredProofChallengesV1 } from "../core/types/device.js";

export type LicenseVerificationInput = MajikLicense | MjklicDocumentV1 | Uint8Array;

export interface MajikLicenseVerifierPort {
  verifyDetailed(input: LicenseVerificationInput, options?: VerificationOptions): Promise<VerificationResult>;
  createSubjectSessionChallenge?(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<SubjectSessionChallengeV1>;
  createDeviceProofChallenge?(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<DeviceProofChallengeV1>;
  createRequiredProofChallenges?(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<RequiredProofChallengesV1>;
  createDeviceProofChallenge?(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "deviceProof">,
  ): Promise<DeviceProofChallengeV1>;
  createRequiredProofChallenges?(
    input: LicenseVerificationInput,
    options: Omit<VerificationOptions, "subjectSessionProof" | "deviceProof">,
  ): Promise<RequiredProofChallengesV1>;
}
