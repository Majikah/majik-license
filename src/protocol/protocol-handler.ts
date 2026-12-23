import type { LicenseLimits } from "../core/limits.js";
import type { MajikLicenseDocumentModel } from "../core/model/types.js";
import type { LicensePayloadV1 } from "../core/types/payload.js";
import type { MjklicDocumentV1 } from "../core/types/document.js";
import type { LicenseDocumentCodecs } from "../factory/types.js";

export interface ProtocolVersionDescriptor {
  readonly protocolVersion: number;
  readonly payloadSchemaVersion: number;
  readonly containerVersion: number;
}

/** Dependencies supplied when a handler materializes its version-specific model. */
export interface ProtocolModelContext {
  readonly codecs: LicenseDocumentCodecs;
  readonly limits: Partial<LicenseLimits>;
}

export interface ProtocolHandler<TPayload = unknown, TDocument = unknown> {
  readonly protocolVersion: number;
  readonly supportedPayloadSchemaVersions: readonly number[];
  readonly supportedContainerVersions: readonly number[];
  /** Validate and normalize this protocol generation's signed payload. */
  validatePayload(input: unknown): TPayload;
  /** Validate and normalize the complete outer document for this protocol generation. */
  validateDocument(input: unknown): TDocument;
  /** Return deterministic canonical bytes that the protocol defines as the signed payload input. */
  canonicalizePayload(payload: TPayload): Uint8Array;
  /**
   * Normalize a decoded protocol-specific CBOR wire value before document
   * validation/model construction. Optional when wire and normalized models match.
   */
  decodeWireDocument?(input: unknown): unknown;
  /**
   * Validate and materialize the immutable model owned by this protocol version.
   * Implementations must return a frozen MajikLicenseDocumentModel with a
   * protocolDescriptor matching the source document's declared version tuple.
   * Optional so low-level validation-only handlers can still be registered.
   */
  createModel?(document: unknown, context: ProtocolModelContext): MajikLicenseDocumentModel;
}

export type MjklicV1ProtocolHandler = ProtocolHandler<LicensePayloadV1, MjklicDocumentV1>;
