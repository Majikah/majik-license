import type { DeterministicCborCodec } from "../core/cbor/types.js";
import type { StrictJsonCodec } from "../serialization/json/types.js";

export interface LicenseDocumentCodecs {
  readonly cbor: DeterministicCborCodec;
  readonly json: StrictJsonCodec;
}
