import type { LicenseDigest } from "../types/proofs.js";

/** JSON-normalized digest shape returned by Majik Signature's hash API. */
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

/** Compare two digest descriptors by algorithm and digest value. */
export function equalLicenseDigests(left: LicenseDigest, right: LicenseDigest): boolean {
  return left.algorithm === right.algorithm && left.value === right.value;
}
