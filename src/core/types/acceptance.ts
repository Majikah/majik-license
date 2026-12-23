/** Controls how many license subjects must sign an acceptance statement before the issuer may finalize the license. */
export type RecipientAcceptancePolicy =
  | { readonly mode: "none" }
  | { readonly mode: "all" }
  | { readonly mode: "threshold"; readonly threshold: number };

/** Controls whether a subject key must be enrolled at issuance or prove current control during a later session. */
export type SubjectProofPolicy =
  | { readonly mode: "none" }
  | { readonly mode: "enrollment" }
  | { readonly mode: "session"; readonly maxAgeSeconds: number };
