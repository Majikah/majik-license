import type { RevocationProvider, RevocationReference, RevocationStatus } from "../core/types/revocation.js";

export interface RevocationCheckRequest {
  readonly licenseId: string;
  readonly issuerId: string;
  readonly reference: RevocationReference;
  readonly now: string;
  readonly maximumStatusAgeSeconds: number;
}

export interface RevocationChecker {
  check(request: RevocationCheckRequest): Promise<RevocationStatus>;
}

export type { RevocationProvider, RevocationReference, RevocationStatus };
