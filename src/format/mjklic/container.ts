import type { LicenseLimits } from "../../core/limits.js";
import { MJKLIC_V1_CBOR_OPTIONS, type CborValue, type DeterministicCborCodec } from "../../core/cbor/types.js";
import { DEFAULT_LICENSE_LIMITS, resolveLicenseLimits } from "../../core/limits.js";
import { MajikLicenseLimitError } from "../../core/errors/index.js";
import { validateLicenseDocumentV1 } from "../../core/validation/document-validator.js";
import type { MjklicDocumentV1 } from "../../core/types/document.js";

/**
 * MJKLIC V1 container boundary. The file is one top-level deterministic CBOR
 * document map, without a ZIP wrapper, JSON text payload, or prefix framing.
 */
export class MjklicContainerCodec {
  readonly #cbor: DeterministicCborCodec;
  readonly #limits: LicenseLimits;

  constructor(cbor: DeterministicCborCodec, limits: LicenseLimits = DEFAULT_LICENSE_LIMITS) {
    if (!cbor || typeof cbor.encode !== "function" || typeof cbor.decode !== "function") {
      throw new TypeError("MjklicContainerCodec requires a deterministic-CBOR codec");
    }
    this.#cbor = cbor;
    this.#limits = resolveLicenseLimits(limits);
  }

  encode(document: MjklicDocumentV1): Uint8Array {
    const validated = validateLicenseDocumentV1(document, this.#limits);
    const bytes = this.#cbor.encode(validated as unknown as CborValue, MJKLIC_V1_CBOR_OPTIONS);
    if (!(bytes instanceof Uint8Array)) throw new TypeError("CBOR codec must return Uint8Array");
    if (bytes.byteLength === 0 || bytes.byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("MJKLIC encoded size is outside the allowed range", {
        context: { byteLength: bytes.byteLength, maximum: this.#limits.maxDocumentBytes },
      });
    }
    return bytes.slice();
  }

  decode(bytes: Uint8Array): MjklicDocumentV1 {
    if (!(bytes instanceof Uint8Array)) throw new TypeError("MJKLIC input must be Uint8Array");
    if (bytes.byteLength === 0 || bytes.byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("MJKLIC input size is outside the allowed range", {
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
    return validateLicenseDocumentV1(decoded, this.#limits);
  }
}
