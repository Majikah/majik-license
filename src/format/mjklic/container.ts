import type { DeterministicCborCodec } from "../../core/cbor/types.js";
import { DEFAULT_LICENSE_LIMITS } from "../../core/limits.js";
import type { MjklicDocumentV1 } from "../../core/types/document.js";
import { MajikLicenseV1CborWireCodec } from "../../protocol/v1/cbor-wire-codec.js";

/**
 * MJKLIC V1 container boundary. The file is one top-level deterministic CBOR
 * document map, without a ZIP wrapper, JSON text payload, or prefix framing.
 */
export class MjklicContainerCodec {
  readonly #wireCodec: MajikLicenseV1CborWireCodec;

  constructor(cbor: DeterministicCborCodec, limits = DEFAULT_LICENSE_LIMITS) {
    this.#wireCodec = new MajikLicenseV1CborWireCodec(cbor, { limits });
  }

  encode(document: MjklicDocumentV1): Uint8Array {
    return this.#wireCodec.encode(document);
  }

  decode(bytes: Uint8Array): MjklicDocumentV1 {
    return this.#wireCodec.decode(bytes);
  }
}
