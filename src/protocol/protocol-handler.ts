import type { LicensePayloadV1 } from "../core/types/payload.js";
import type { MjklicDocumentV1 } from "../core/types/document.js";

export interface ProtocolVersionDescriptor {
  readonly protocolVersion: number;
  readonly payloadSchemaVersion: number;
  readonly containerVersion: number;
}

export interface ProtocolHandler<TPayload = unknown, TDocument = unknown> {
  readonly protocolVersion: number;
  readonly supportedPayloadSchemaVersions: readonly number[];
  readonly supportedContainerVersions: readonly number[];
  validatePayload(input: unknown): TPayload;
  validateDocument(input: unknown): TDocument;
  canonicalizePayload(payload: TPayload): Uint8Array;
}

export type MjklicV1ProtocolHandler = ProtocolHandler<LicensePayloadV1, MjklicDocumentV1>;
