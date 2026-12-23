import type { ProtocolVersion, PayloadSchemaVersion, ContainerVersion } from "../types/common.js";

/** The protocol, payload schema, and container version tuple used to identify one supported document schema. */
export interface SchemaVersionDescriptor {
  readonly protocolVersion: ProtocolVersion;
  readonly payloadSchemaVersion: PayloadSchemaVersion;
  readonly containerVersion: ContainerVersion;
}

/** Validation contract for a schema version that accepts unknown input and returns its validated value. */
export interface VersionedSchema<T> {
  readonly version: number;
  /** Validate an unknown input value and return the schema's typed representation. */
  validate(input: unknown): T;
}
