import type {
  RevocationCheckContext,
  RevocationProvider,
  RevocationReference,
  RevocationStatus,
} from "../core/types/revocation.js";

/** Request shape for host revocation checkers, including the verifier's freshness policy. */
export interface RevocationCheckRequest extends RevocationCheckContext {
  readonly reference: RevocationReference;
}

/** Optional host abstraction that can be adapted to the core RevocationProvider port. */
export interface RevocationChecker {
  check(request: RevocationCheckRequest): Promise<RevocationStatus>;
}

export type { RevocationProvider };
