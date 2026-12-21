export type AlgorithmId = string;

export interface SignatureAlgorithmPolicy {
  /** Majik Signature's Hybrid Standard is used when algorithms are omitted. */
  readonly algorithms?: readonly AlgorithmId[];
  /** Experimental algorithms are rejected unless the issuer explicitly opts in. */
  readonly allowExperimental?: boolean;
}

export interface ResolvedSignatureAlgorithmPolicy {
  readonly algorithms: readonly AlgorithmId[];
  readonly mode: "issuer";
  readonly semantics: "all-required";
}
