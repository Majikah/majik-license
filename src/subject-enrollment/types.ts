import type { AlgorithmId } from "../core/types/algorithm.js";
import type { IsoDateTime, JsonObject } from "../core/types/common.js";

/** Fixed-domain signing request for a local/non-exporting subject key handle. */
export interface SubjectEnrollmentSigningRequest {
  readonly payload: Uint8Array;
  readonly domain: "MJKLIC:SUBJECT-ENROLLMENT:V1\0";
  readonly requiredAlgorithms: readonly AlgorithmId[];
  readonly allowExperimental?: boolean;
  readonly timestamp: IsoDateTime;
  readonly validUntil: IsoDateTime;
}

/** The provider signs through a local key handle and never returns private material. */
export interface SubjectEnrollmentSigningProvider {
  /** Sign the issuer's exact enrollment challenge statement through a local subject key handle without exporting private material. */
  signDetached(request: SubjectEnrollmentSigningRequest): Promise<JsonObject>;
}
