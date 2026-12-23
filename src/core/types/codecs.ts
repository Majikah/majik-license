import type { DeterministicCborCodec } from "../cbor/types.js";
import type { StrictJsonCodec } from "../../serialization/json/types.js";

/** Codec dependencies shared by V1 document models, factories and developer utilities. */
export interface LicenseDocumentCodecs {
  readonly cbor: DeterministicCborCodec;
  readonly json: StrictJsonCodec;
}
