import type { LicenseDigest } from "../types/proofs.js";

export interface MajikHashJson {
  readonly alg: string;
  readonly hash: string;
}

/** Map a Majik Signature hash JSON value into the SDK's protocol-neutral digest. */
export function toLicenseDigest(digest: MajikHashJson): LicenseDigest {
  return Object.freeze({
    algorithm: digest.alg.replace(/^hash:/, ""),
    value: digest.hash,
  });
}

export function equalLicenseDigests(left: LicenseDigest, right: LicenseDigest): boolean {
  return left.algorithm === right.algorithm && left.value === right.value;
}
