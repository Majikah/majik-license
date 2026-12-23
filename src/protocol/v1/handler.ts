import { MajikLicense as MajikLicenseDocumentV1 } from "../../core/model/majik-license.js";
import { MajikLicenseConfigurationError } from "../../core/errors/index.js";
import { validateLicenseDocumentV1 } from "../../core/validation/document-validator.js";
import { validateLicensePayloadV1 } from "../../core/validation/payload-validator.js";
import type { LicenseLimits } from "../../core/limits.js";
import type { LicensePayloadV1 } from "../../core/types/payload.js";
import type { MjklicDocumentV1 } from "../../core/types/document.js";
import type { ProtocolHandler, ProtocolModelContext } from "../protocol-handler.js";
import type { MajikLicenseDocumentModel } from "../../core/model/types.js";
import type { V1PayloadCanonicalizer } from "./canonical.js";
import type { MajikLicenseV1CborWireCodec } from "./cbor-wire-codec.js";

/** V1 handler binds version metadata, validation, model creation and canonicalization. */
export class MajikLicenseV1Handler implements ProtocolHandler<LicensePayloadV1, MjklicDocumentV1> {
  readonly protocolVersion = 1;
  readonly supportedPayloadSchemaVersions = Object.freeze([1]);
  readonly supportedContainerVersions = Object.freeze([1]);
  readonly #canonicalizer: V1PayloadCanonicalizer;
  readonly #limits: Partial<LicenseLimits>;
  readonly #wireCodec?: MajikLicenseV1CborWireCodec;

  /** Create the V1 handler with a canonicalizer, parser limits, and optional wire codec. */
  constructor(
    canonicalizer: V1PayloadCanonicalizer,
    limits: Partial<LicenseLimits> = {},
    wireCodec?: MajikLicenseV1CborWireCodec,
  ) {
    if (!canonicalizer || typeof canonicalizer.encode !== "function") {
      throw new MajikLicenseConfigurationError("V1 protocol handler requires a payload canonicalizer");
    }
    this.#canonicalizer = canonicalizer;
    this.#limits = Object.freeze({ ...limits });
    this.#wireCodec = wireCodec;
  }

  /** Validate and normalize one V1 signed payload. */
  validatePayload(input: unknown): LicensePayloadV1 {
    return validateLicensePayloadV1(input, this.#limits);
  }

  /** Validate and normalize one complete MJKLIC V1 document. */
  validateDocument(input: unknown): MjklicDocumentV1 {
    return validateLicenseDocumentV1(input, this.#limits);
  }

  /** Return the deterministic canonical bytes authenticated by V1 signatures. */
  canonicalizePayload(payload: LicensePayloadV1): Uint8Array {
    return this.#canonicalizer.encode(this.validatePayload(payload));
  }

  /** Convert decoded CBOR byte strings into the normalized V1 document shape. */
  decodeWireDocument(input: unknown): unknown {
    if (!this.#wireCodec) {
      throw new MajikLicenseConfigurationError("V1 wire decoding requires a configured CBOR wire codec");
    }
    return this.#wireCodec.decodeWireValue(input);
  }

  /** Validate and create the immutable V1 document model. */
  createModel(document: unknown, context: ProtocolModelContext): MajikLicenseDocumentModel {
    // fromDocument owns the one authoritative V1 structural-validation pass.
    return MajikLicenseDocumentV1.fromDocument(document, context.codecs, context.limits);
  }
}
