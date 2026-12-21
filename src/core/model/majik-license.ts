import { MajikLicenseLimitError } from "../errors/index.js";
import type { LicenseLimits } from "../limits.js";
import { DEFAULT_LICENSE_LIMITS } from "../limits.js";
import type { DeterministicCborCodec, CborValue } from "../cbor/types.js";
import type { StrictJsonCodec } from "../../serialization/json/types.js";
import type { LicenseDocumentCodecs } from "../../factory/types.js";
import type { MjklicDocumentV1, LicenseLifecycleState } from "../types/document.js";
import type { EntitlementGrant } from "../types/entitlement.js";

/**
 * Immutable, structurally validated license document.
 * Parsing/construction does not establish authenticity; use MajikLicenseVerifier.
 */
export class MajikLicense {
  readonly #document: MjklicDocumentV1;
  readonly #codecs: LicenseDocumentCodecs;
  readonly #limits: LicenseLimits;

  private constructor(document: MjklicDocumentV1, codecs: LicenseDocumentCodecs, limits: LicenseLimits) {
    this.#document = document;
    this.#codecs = codecs;
    this.#limits = limits;
    Object.freeze(this);
  }

  static fromValidatedDocument(
    document: MjklicDocumentV1,
    codecs: LicenseDocumentCodecs,
    limits: LicenseLimits = DEFAULT_LICENSE_LIMITS,
  ): MajikLicense {
    return new MajikLicense(document, codecs, limits);
  }

  get document(): MjklicDocumentV1 {
    return this.#document;
  }

  get payload() {
    return this.#document.payload;
  }

  /** Derived from structural attestation presence only; it is not a verified/trusted status. */
  get lifecycleState(): LicenseLifecycleState {
    return this.#document.proofs.finalizationAttestation ? "finalized" : "pending";
  }

  get isFinalized(): boolean {
    return this.lifecycleState === "finalized";
  }

  toJSON(): MjklicDocumentV1 {
    return this.#document;
  }

  stringifyJSON(): string {
    return this.#codecs.json.encode(this.#document);
  }

  toCBOR(): Uint8Array {
    const bytes = this.#codecs.cbor.encode(this.#document as unknown as CborValue);
    if (!(bytes instanceof Uint8Array)) {
      throw new TypeError("CBOR codec must return Uint8Array");
    }
    if (bytes.byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("Encoded MJKLIC document exceeds the configured size limit", {
        context: { byteLength: bytes.byteLength, maximum: this.#limits.maxDocumentBytes },
      });
    }
    return bytes.slice();
  }

  /** A V1 .mjklic file is exactly one deterministic CBOR document item. */
  toBytes(): Uint8Array {
    return this.toCBOR();
  }

  /**
   * Returns claim presence only. Call this only after the verifier has approved
   * the license and the caller has selected the correct subject context.
   */
  hasEntitlement(name: string, subjectId?: string): boolean {
    if (this.#document.payload.entitlements.some((grant) => grant.name === name)) return true;
    if (!subjectId) return false;
    const subject = this.#document.payload.subjects.find((item) => item.subjectId === subjectId);
    return subject?.entitlements?.some((grant) => grant.name === name) ?? false;
  }

  getEntitlements(subjectId?: string): readonly EntitlementGrant[] {
    const licenseGrants = this.#document.payload.entitlements;
    if (!subjectId) return licenseGrants;
    const subject = this.#document.payload.subjects.find((item) => item.subjectId === subjectId);
    if (!subject) return Object.freeze([]);
    return Object.freeze([...licenseGrants, ...(subject.entitlements ?? [])]);
  }
}
