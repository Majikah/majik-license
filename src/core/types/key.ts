import type { Base64Url, IsoDateTime, KeyFingerprint, KeyId } from "./common.js";

/** Public key bytes only. Secret/private key material has no representation in this type. */
export interface PublicKeyDescriptor {
  readonly keyId: KeyId;
  readonly algorithmId: string;
  readonly encoding: "base64url";
  readonly publicKey: Base64Url;
}

export interface SubjectKeyBinding {
  readonly fingerprint: KeyFingerprint;
  readonly keys: readonly PublicKeyDescriptor[];
  readonly enrolledAt?: IsoDateTime;
  readonly enrollmentProofId?: string;
}

export interface SignerDescriptor {
  readonly signerId: string;
  readonly keys: readonly PublicKeyDescriptor[];
}
