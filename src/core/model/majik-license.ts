import { MajikLicenseConfigurationError, MajikLicenseLimitError } from "../errors/index.js";
import type { LicenseLimits } from "../limits.js";
import { resolveLicenseLimits } from "../limits.js";
import type { LicenseDocumentCodecs } from "../types/codecs.js";
import { MajikLicenseV1CborWireCodec } from "../../protocol/v1/cbor-wire-codec.js";
import type { MjklicDocumentV1, LicenseLifecycleState } from "../types/document.js";
import type { EntitlementGrant } from "../types/entitlement.js";
import type { LicensePayloadV1 } from "../types/payload.js";
import type { LicenseMetadata } from "../types/license-metadata.js";
import { MAJIK_LICENSE_DOCUMENT_MODEL, type MajikLicenseDocumentModel } from "./types.js";
import { validateLicenseDocumentV1 } from "../validation/document-validator.js";

/**
 * Immutable V1 license document model.
 * Parsing/construction does not establish authenticity; use MajikLicenseVerifier.
 */
export class MajikLicense implements MajikLicenseDocumentModel<MjklicDocumentV1, LicensePayloadV1> {
  readonly [MAJIK_LICENSE_DOCUMENT_MODEL] = true as const;
  readonly protocolDescriptor = Object.freeze({
    protocolVersion: 1 as const,
    payloadSchemaVersion: 1 as const,
    containerVersion: 1 as const,
  });
  readonly #document: MjklicDocumentV1;
  readonly #codecs: LicenseDocumentCodecs;
  readonly #limits: LicenseLimits;
  readonly #wireCodec: MajikLicenseV1CborWireCodec;

  private constructor(
    document: MjklicDocumentV1,
    codecs: LicenseDocumentCodecs,
    limits: LicenseLimits,
    wireCodec: MajikLicenseV1CborWireCodec,
  ) {
    this.#document = document;
    this.#codecs = codecs;
    this.#limits = limits;
    this.#wireCodec = wireCodec;
    Object.freeze(this);
  }

  static fromDocument(
    input: unknown,
    codecs: LicenseDocumentCodecs,
    limitOverrides: Partial<LicenseLimits> = {},
  ): MajikLicense {
    if (!codecs || typeof codecs.cbor?.encode !== "function" ||
        typeof codecs.cbor?.decode !== "function" ||
        typeof codecs.json?.encode !== "function" ||
        typeof codecs.json?.decode !== "function") {
      throw new MajikLicenseConfigurationError("Both deterministic-CBOR and strict-JSON codecs are required");
    }
    const limits = resolveLicenseLimits(limitOverrides);
    const document = validateLicenseDocumentV1(input, limits);
    const wireCodec = new MajikLicenseV1CborWireCodec(codecs.cbor, { limits });
    return new MajikLicense(document, codecs, limits, wireCodec);
  }

  get protocolVersion(): 1 {
    return this.#document.protocolVersion;
  }

  get document(): MjklicDocumentV1 {
    return this.#document;
  }

  get payload(): LicensePayloadV1 {
    return this.#document.payload;
  }

  /** Immutable, unverified display metadata; this is not an authenticated issuer identity. */
  get metadata(): LicenseMetadata | undefined {
    return this.#document.metadata;
  }

  /** Return a new document with replacement display metadata; undefined removes it. */
  withMetadata<TMetadata extends LicenseMetadata>(metadata: TMetadata): MajikLicense;
  withMetadata(metadata: undefined): MajikLicense;
  withMetadata(metadata: LicenseMetadata | undefined): MajikLicense {
    return MajikLicense.fromDocument({
      format: this.#document.format,
      protocolVersion: this.#document.protocolVersion,
      containerVersion: this.#document.containerVersion,
      payload: this.#document.payload,
      proofs: this.#document.proofs,
      ...(metadata !== undefined ? { metadata } : {}),
    }, this.#codecs, this.#limits);
  }

  /** Derived from finalization-attestation presence only; it is not a verified/trusted status. */
  get lifecycleState(): LicenseLifecycleState {
    return this.#document.proofs.finalizationAttestation ? "finalized" : "pending";
  }

  get isFinalized(): boolean {
    return this.lifecycleState === "finalized";
  }

  get isPending(): boolean {
    return this.lifecycleState === "pending";
  }

  toJSON(): MjklicDocumentV1 {
    return this.#document;
  }

  stringifyJSON(): string {
    const text = this.#codecs.json.encode(this.#document);
    if (new TextEncoder().encode(text).byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("Encoded JSON document exceeds the configured size limit", {
        context: { maximum: this.#limits.maxDocumentBytes },
      });
    }
    return text;
  }

  toCBOR(): Uint8Array {
    return this.#wireCodec.encode(this.#document);
  }

  /** A V1 .mjklic file is exactly one deterministic CBOR document item. */
  toBytes(): Uint8Array {
    return this.toCBOR();
  }

  /** Claim-presence helper only; it does not perform cryptographic verification. */
  hasEntitlement(name: string, subjectId?: string): boolean {
    if (subjectId && !this.#document.payload.subjects.some((item) => item.subjectId === subjectId)) return false;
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
