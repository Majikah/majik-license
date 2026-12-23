import type { MjklicDocumentV1 } from "../../core/types/document.js";

/** Public alias for the validated MJKLIC V1 outer document shape. */
export type MjklicDocument = MjklicDocumentV1;
/** Supported binary format labels accepted by the MJKLIC container API. */
export type MjklicBinaryFormat = "cbor" | "mjklic";
