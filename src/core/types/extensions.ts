import type { IsoDateTime, IssuerId, JsonValue, LicenseId } from "./common.js";

export interface LicenseExtension {
  readonly namespace: string;
  readonly critical: boolean;
  readonly value: JsonValue;
}

/** Verifier-derived context supplied only after the license has authenticated. */
export interface CriticalExtensionEvaluationContext {
  readonly licenseId: LicenseId;
  readonly issuerId: IssuerId;
  readonly audience?: string;
  readonly subjectId?: string;
  readonly now: IsoDateTime;
}

/** A trusted host evaluator's policy outcome for one critical extension. */
export interface CriticalExtensionEvaluationResult {
  readonly valid: boolean;
  /** Stable, safe reason code; raw extension data must not be included. */
  readonly reasonCode?: string;
}

/**
 * Trusted host policy boundary for critical extension semantics.
 *
 * supports() is capability discovery only; successful verification also
  /** Evaluate the exact signed extension against authenticated context and return a safe, explicit validity result. */
 * requires evaluate() to process the exact signed extension and return valid.
 */
export interface CriticalExtensionEvaluator {
  /** Report whether this trusted evaluator implements the specified critical extension namespace. */
  supports(namespace: string): boolean;
  /** Evaluate the exact signed extension against authenticated context and return a safe, explicit validity result. */
  evaluate(
    extension: LicenseExtension,
    context: CriticalExtensionEvaluationContext,
  ): Promise<CriticalExtensionEvaluationResult>;
}
