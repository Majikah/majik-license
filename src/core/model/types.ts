/**
 * Runtime brand for immutable version-specific document models.
 * The symbol cannot appear in ordinary JSON and prevents raw document fields
 * from being mistaken for trusted SDK model metadata.
 */
export const MAJIK_LICENSE_DOCUMENT_MODEL: unique symbol =
  Symbol.for("@majikah/majik-license/document-model") as never;

/**
 * Protocol-neutral contract shared by version-specific immutable license models.
 * Each model carries its own immutable version tuple, so the root can inspect
 * protocol metadata without relying on a V1-specific instanceof check.
 */
export interface MajikLicenseDocumentModel<
  TDocument = unknown,
  TPayload = unknown,
> {
  readonly [MAJIK_LICENSE_DOCUMENT_MODEL]: true;
  readonly protocolVersion: number;
  readonly protocolDescriptor: {
    readonly protocolVersion: number;
    readonly payloadSchemaVersion: number;
    readonly containerVersion: number;
  };
  readonly document: TDocument;
  readonly payload: TPayload;
  /** Return the normalized outer document represented by this immutable protocol-specific model. */
  toJSON(): TDocument;
  /** Return the document's normative binary representation. */
  toBytes(): Uint8Array;
}
