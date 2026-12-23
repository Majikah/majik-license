/** Identifier of a signature algorithm registered by Majik Signature. */
export type AlgorithmId = string;

/** Issuer-selected signature algorithms and the explicit opt-in for experimental algorithms. */
export interface SignatureAlgorithmPolicy {
  /** Majik Signature's Hybrid Standard is used when algorithms are omitted. */
  readonly algorithms?: readonly AlgorithmId[];
  /** Experimental algorithms are rejected unless the issuer explicitly opts in. */
  readonly allowExperimental?: boolean;
}

/** Normalized all-required algorithm policy fixed by the issuer for one license envelope. */
export interface ResolvedSignatureAlgorithmPolicy {
  readonly algorithms: readonly AlgorithmId[];
  readonly mode: "issuer";
  readonly semantics: "all-required";
}
