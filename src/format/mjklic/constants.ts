/** Format identifier stored in every MJKLIC document. */
export const MJKLIC_FORMAT = "MJKLIC" as const;
/** Recommended file extension for serialized MJKLIC license documents. */
export const MJKLIC_EXTENSION = ".mjklic" as const;
/** Proposed media type for MJKLIC documents; registration status should be confirmed before treating it as an official media type. */
export const MJKLIC_MEDIA_TYPE = "application/vnd.majikah.mjklic" as const;
/** Current MJKLIC document protocol version implemented by this package. */
export const MJKLIC_PROTOCOL_VERSION = 1 as const;
/** Current logical signed-payload schema version implemented by this package. */
export const MJKLIC_PAYLOAD_SCHEMA_VERSION = 1 as const;
/** Current outer binary container version implemented by this package. */
export const MJKLIC_CONTAINER_VERSION = 1 as const;
/** Majik Signature envelope version used by the current MJKLIC V1 profile. */
export const MJKLIC_SIGNATURE_ENVELOPE_VERSION = 2 as const;
/** Normative binary encoding profile used by MJKLIC V1. */
export const MJKLIC_BINARY_ENCODING = "rfc8949-core-deterministic-cbor" as const;
