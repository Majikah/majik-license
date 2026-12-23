import { MajikLicenseInputError } from "../errors/index.js";
import type { SignerDescriptor } from "../types/key.js";
import { decodeBase64UrlToBase64 } from "./encoding.js";
import { stableStringify } from "./serialization.js";

export interface ExpectedSignerDescriptor<TKeyId extends string = string> {
  readonly signerId: string;
  readonly keys: readonly {
    readonly id: TKeyId;
    readonly publicKey: string;
  }[];
}

export type KeyIdResolver<TKeyId extends string = string> = (
  algorithmIds: readonly string[],
  field?: string,
) => readonly TKeyId[];

/** Convert a domain signer descriptor to Majik Signature's expected-signer shape. */
export function toExpectedSignerDescriptor<TKeyId extends string>(
  descriptor: SignerDescriptor,
  resolveKeyIds: KeyIdResolver<TKeyId>,
): ExpectedSignerDescriptor<TKeyId> {
  const keyIds = resolveKeyIds(
    descriptor.keys.map((key) => key.algorithmId),
    `signer ${descriptor.signerId} algorithms`,
  );
  const keys = descriptor.keys.map((key) => {
    const id = keyIds.find((candidate) => candidate === key.algorithmId);
    if (!id || key.keyId !== key.algorithmId || key.encoding !== "base64url") {
      throw new MajikLicenseInputError(
        `Signer ${descriptor.signerId} has a non-canonical public-key descriptor`,
      );
    }
    return Object.freeze({
      id,
      publicKey: decodeBase64UrlToBase64(key.publicKey, `signer ${descriptor.signerId} public key`),
    });
  });

  return Object.freeze({
    signerId: descriptor.signerId,
    keys: Object.freeze(keys.sort((left, right) =>
      left.id < right.id ? -1 : left.id > right.id ? 1 : 0,
    )),
  });
}

/** Compare expected signer sets independent of signer/key ordering. */
export function equalSignerSets<TKeyId extends string>(
  left: readonly ExpectedSignerDescriptor<TKeyId>[],
  right: readonly ExpectedSignerDescriptor<TKeyId>[],
): boolean {
  const normalize = (signers: readonly ExpectedSignerDescriptor[]) => signers
    .map((signer) => ({
      signerId: signer.signerId,
      keys: [...signer.keys]
        .map((key) => ({ id: key.id, publicKey: key.publicKey }))
        .sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    }))
    .sort((a, b) => a.signerId < b.signerId ? -1 : a.signerId > b.signerId ? 1 : 0);
  return stableStringify(normalize(left)) === stableStringify(normalize(right));
}
