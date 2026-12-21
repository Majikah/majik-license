export type RecipientAcceptancePolicy =
  | { readonly mode: "none" }
  | { readonly mode: "all" }
  | { readonly mode: "threshold"; readonly threshold: number };

export type SubjectProofPolicy =
  | { readonly mode: "none" }
  | { readonly mode: "enrollment" }
  | { readonly mode: "activation" }
  | { readonly mode: "session"; readonly maxAgeSeconds: number };
