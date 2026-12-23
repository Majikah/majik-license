import { MajikLicenseInputError } from "../errors/index.js";
import type { PublicKeyDescriptor, SignerDescriptor, SubjectKeyBinding } from "../types/key.js";

import { equalStringSets } from "./collections.js";
import { decodeBase64UrlToBase64 } from "./encoding.js";
import { stableStringify } from "./serialization.js";


/** Public signer identity and key list used when building an expected signer descriptor. */
export interface SignerDescriptorSource {
  readonly signerId: string;
  readonly keys: readonly PublicKeyDescriptor[];
}

/** Validation options for trusted public-key descriptor construction. */
export interface TrustedSignerDescriptorOptions {
  readonly maximumPublicKeyLength?: number;
  readonly publicKeyField?: string;
}

/** Reason a signer descriptor could not be safely constructed from its source. */
export type SignerDescriptorBuildFailure =
  | { readonly reason: "missing-key-list" }
  | { readonly reason: "algorithm-key-not-unique"; readonly algorithmId: string }
  | { readonly reason: "algorithm-set-mismatch" }
  | { readonly reason: "non-canonical-key" }
  | { readonly reason: "invalid-public-key"; readonly cause: unknown };

/** Discriminated result containing either a validated signer descriptor or a safe build failure. */
export type SignerDescriptorBuildResult =
  | { readonly success: true; readonly descriptor: SignerDescriptor }
  | ({ readonly success: false } & SignerDescriptorBuildFailure);

function isCanonicalPublicKey(key: PublicKeyDescriptor): boolean {
  return key.keyId === key.algorithmId && key.encoding === "base64url";
}

function isValidPublicKey(
  key: PublicKeyDescriptor,
  field: string,
  maximumLength?: number,
): SignerDescriptorBuildFailure | undefined {
  try {
    if (maximumLength !== undefined && key.publicKey.length > maximumLength) {
      throw new MajikLicenseInputError(`${field} exceeds the maximum encoded public-key length`);
    }
    decodeBase64UrlToBase64(key.publicKey, field);
    return undefined;
  } catch (cause) {
    return { reason: "invalid-public-key", cause };
  }
}

/** Build a signer descriptor from an independently trusted issuer key record. */
export function buildSignerDescriptorFromTrustedKey(
  trusted: SignerDescriptorSource,
  algorithmIds: readonly string[],
  options: TrustedSignerDescriptorOptions = {},
): SignerDescriptorBuildResult {
  if (!Array.isArray(trusted.keys)) return { success: false, reason: "missing-key-list" };

  const selected: PublicKeyDescriptor[] = [];
  for (const algorithmId of algorithmIds) {
    const matches = trusted.keys.filter((key: PublicKeyDescriptor) => key.algorithmId === algorithmId);
    if (matches.length !== 1 || !matches[0]) {
      return { success: false, reason: "algorithm-key-not-unique", algorithmId };
    }
    selected.push(matches[0]);
  }
  if (selected.some((key) => !isCanonicalPublicKey(key))) {
    return { success: false, reason: "non-canonical-key" };
  }
  for (const key of selected) {
    const failure = isValidPublicKey(
      key,
      options.publicKeyField ?? "trusted issuer public key",
      options.maximumPublicKeyLength,
    );
    if (failure) return { success: false, ...failure };
  }

  return {
    success: true,
    descriptor: Object.freeze({
      signerId: trusted.signerId,
      keys: Object.freeze(selected.map((key) => Object.freeze({ ...key }))),
    }),
  };
}

/** Build a signer descriptor from a subject binding that exactly matches the issuer algorithm set. */
export function buildSignerDescriptorFromBinding(
  binding: SubjectKeyBinding,
  algorithmIds: readonly string[],
): SignerDescriptorBuildResult {
  const keys = Array.from(binding.keys);
  if (
    keys.length !== algorithmIds.length ||
    !equalStringSets(keys.map((key) => key.algorithmId), algorithmIds, { rejectDuplicates: true })
  ) {
    return { success: false, reason: "algorithm-set-mismatch" };
  }
  if (keys.some((key) => !isCanonicalPublicKey(key))) {
    return { success: false, reason: "non-canonical-key" };
  }
  for (const key of keys) {
    const failure = isValidPublicKey(key, `subject ${binding.fingerprint} public key`);
    if (failure) return { success: false, ...failure };
  }

  return {
    success: true,
    descriptor: Object.freeze({
      signerId: binding.fingerprint,
      keys: Object.freeze(keys.map((key) => Object.freeze({ ...key }))),
    }),
  };
}

/** Normalized signer descriptor shape passed to the Majik Signature library. */
export interface ExpectedSignerDescriptor<TKeyId extends string = string> {
  readonly signerId: string;
  readonly keys: readonly {
    readonly id: TKeyId;
    readonly publicKey: string;
  }[];
}

/** Maps protocol algorithm names to the exact key IDs registered by Majik Signature. */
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
