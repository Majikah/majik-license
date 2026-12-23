import type { IsoDateTime, IssuerId, KeyId } from "./common.js";
import type { PublicKeyDescriptor } from "./key.js";

export interface IssuerDescriptor {
  readonly issuerId: IssuerId;
  readonly keyId: KeyId;
  readonly signerId: string;
  readonly displayName?: string;
}

export interface TrustedIssuerKey {
  readonly issuerId: IssuerId;
  readonly keyId: KeyId;
  readonly signerId: string;
  readonly keys: readonly PublicKeyDescriptor[];
  readonly notBefore?: IsoDateTime;
  readonly expiresAt?: IsoDateTime;
  readonly status: "active" | "retired" | "revoked";
}

export interface TrustedIssuer {
  readonly issuerId: IssuerId;
  readonly keys: readonly TrustedIssuerKey[];
}

export interface IssuerTrustProvider {
  /** Resolve the requested issuer/key pair from an independent trusted source; return undefined when it is not trusted. */
  resolve(issuerId: IssuerId, keyId: KeyId): Promise<TrustedIssuerKey | undefined>;
}
