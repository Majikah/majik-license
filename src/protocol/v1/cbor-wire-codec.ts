import {
  MajikLicenseConfigurationError,
  MajikLicenseInputError,
  MajikLicenseLimitError,
  MajikLicenseParseError,
} from "../../core/errors/index.js";
import { resolveLicenseLimits, type LicenseLimits } from "../../core/limits.js";
import { MJKLIC_V1_CBOR_OPTIONS } from "../../core/cbor/types.js";
import type { DeterministicCborCodec } from "../../core/cbor/types.js";
import { validateLicenseDocumentV1 } from "../../core/validation/document-validator.js";
import type { MjklicDocumentV1 } from "../../core/types/document.js";
import { MajikSignatureV2CborWireCodec } from "../../adapters/majik-signature/v2-cbor-wire-codec.js";
import { MajikLicenseV1WireMapper, type MjklicV1WireCodec } from "./wire.js";

/** Concrete V1 wire codec: one deterministic CBOR item, no container prefix. */
export class MajikLicenseV1CborWireCodec implements MjklicV1WireCodec {
  readonly #cbor: DeterministicCborCodec;
  readonly #limits: LicenseLimits;
  readonly #mapper: MajikLicenseV1WireMapper;

  constructor(
    cbor: DeterministicCborCodec,
    options: {
      readonly limits?: Partial<LicenseLimits>;
      readonly signatureWireCodec?: MajikSignatureV2CborWireCodec;
    } = {},
  ) {
    if (!cbor || typeof cbor.encode !== "function" || typeof cbor.decode !== "function") {
      throw new MajikLicenseConfigurationError("MajikLicenseV1CborWireCodec requires a deterministic-CBOR codec");
    }
    this.#cbor = cbor;
    this.#limits = resolveLicenseLimits(options.limits);
    this.#mapper = new MajikLicenseV1WireMapper(
      options.signatureWireCodec ?? new MajikSignatureV2CborWireCodec(),
    );
    Object.freeze(this);
  }

  encode(document: MjklicDocumentV1): Uint8Array {
    const validated = validateLicenseDocumentV1(document, this.#limits);
    const wire = this.#mapper.documentToWire(validated);
    const bytes = this.#cbor.encode(wire, MJKLIC_V1_CBOR_OPTIONS);
    if (!(bytes instanceof Uint8Array)) {
      throw new MajikLicenseConfigurationError("Deterministic CBOR codec must return Uint8Array");
    }
    if (bytes.byteLength === 0 || bytes.byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("MJKLIC binary document size is outside the allowed range", {
        context: { byteLength: bytes.byteLength, maximum: this.#limits.maxDocumentBytes },
      });
    }
    return bytes.slice();
  }

  decode(bytes: Uint8Array): MjklicDocumentV1 {
    if (!(bytes instanceof Uint8Array)) {
      throw new MajikLicenseInputError("MJKLIC binary input must be Uint8Array");
    }
    if (bytes.byteLength === 0) {
      throw new MajikLicenseParseError("MJKLIC binary input must not be empty");
    }
    if (bytes.byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("MJKLIC binary document exceeds the configured size limit", {
        context: { byteLength: bytes.byteLength, maximum: this.#limits.maxDocumentBytes },
      });
    }
    const decoded = this.#cbor.decode(bytes, {
      limits: this.#limits,
      profile: "rfc8949-core-deterministic",
      requireDeterministic: true,
      allowTags: false,
      allowIndefiniteLengths: false,
      mapKeys: "text-only",
      rejectDuplicateMapKeys: true,
      rejectTrailingData: true,
    });
    return this.decodeWireValue(decoded);
  }

  /** Normalize an already-decoded V1 CBOR value into the JSON document model. */
  decodeWireValue(input: unknown): MjklicDocumentV1 {
    const normalized = this.#mapper.documentFromWire(input);
    return validateLicenseDocumentV1(normalized, this.#limits);
  }
}
