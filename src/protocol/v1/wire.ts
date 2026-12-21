import type { MjklicDocumentV1 } from "../../core/types/document.js";

/** V1's normative binary wire value is one top-level deterministic CBOR map. */
export type MjklicV1WireDocument = MjklicDocumentV1;

export interface MjklicV1WireCodec {
  encode(document: MjklicV1WireDocument): Uint8Array;
  decode(bytes: Uint8Array): unknown;
}
