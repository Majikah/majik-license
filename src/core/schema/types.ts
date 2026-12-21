import type { ProtocolVersion, PayloadSchemaVersion, ContainerVersion } from "../types/common.js";

export interface SchemaVersionDescriptor {
  readonly protocolVersion: ProtocolVersion;
  readonly payloadSchemaVersion: PayloadSchemaVersion;
  readonly containerVersion: ContainerVersion;
}

export interface VersionedSchema<T> {
  readonly version: number;
  validate(input: unknown): T;
}
