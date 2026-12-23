/**
 * Public MajikLicense root orchestrator.
 *
 * The root resolves the declared protocol/schema/container tuple exactly once,
 * then delegates validation and model creation to the registered version handler.
 * Unsupported versions fail closed; no older handler is used as a fallback.
 */
import {
  MajikLicenseConfigurationError,
  MajikLicenseError,
  MajikLicenseInputError,
  MajikLicenseLimitError,
  MajikLicenseParseError,
  MajikLicenseSchemaError,
} from "./core/errors/index.js";
import { resolveLicenseLimits, type LicenseLimits } from "./core/limits.js";
import { MajikLicense as MajikLicenseDocumentV1 } from "./core/model/majik-license.js";
import { MajikLicenseDraft } from "./core/model/majik-license-draft.js";
import { MAJIK_LICENSE_DOCUMENT_MODEL, type MajikLicenseDocumentModel } from "./core/model/types.js";
import { DeterministicCborV1PayloadCanonicalizer } from "./protocol/v1/canonical.js";
import { assertExactKeys, assertPlainRecord } from "./core/validation/guards.js";
import type { ProtocolHandler, ProtocolVersionDescriptor } from "./protocol/protocol-handler.js";
import { MajikLicenseProtocolDispatcher } from "./protocol/dispatch.js";
import { MajikLicenseV1Handler } from "./protocol/v1/handler.js";
import { MajikLicenseV1CborWireCodec } from "./protocol/v1/cbor-wire-codec.js";
import type { V1PayloadCanonicalizer } from "./protocol/v1/canonical.js";
import { MajikLicenseFactory } from "./factory/majik-license-factory.js";
import type {
  LicenseDocumentCodecs,
  MultiUserLicenseDraftOptions,
  PerpetualLicenseDraftOptions,
  SingleUserLicenseDraftOptions,
} from "./factory/types.js";
import type { IssueOptions } from "./core/types/options.js";
import type { MajikLicenseIssuer } from "./issuer/majik-license-issuer.js";

  /** Configuration for the root SDK, including codecs, optional issuance, limits, and protocol handlers. */
export interface MajikLicenseOptions {
  /** Strict JSON and deterministic-CBOR codec implementations. */
  readonly codecs: LicenseDocumentCodecs;
  /**
   * Optional issuer facade used by the root's issue convenience methods.
   * Draft creation and parsing remain available without issuer configuration.
   */
  readonly issuer?: Pick<MajikLicenseIssuer, "issue">;
  readonly limits?: Partial<LicenseLimits>;
  /** Additional protocol generations; V1 is registered automatically. */
  readonly additionalProtocolHandlers?: readonly ProtocolHandler[];
  /** Optional override for the V1 signed-payload canonicalizer. */
  readonly v1Canonicalizer?: V1PayloadCanonicalizer;
}

function readOwnDataProperty(record: Record<string, unknown>, key: string, field: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(record, key);
  if (!descriptor || !descriptor.enumerable || !("value" in descriptor) ||
      typeof descriptor.get === "function" || typeof descriptor.set === "function") {
    throw new MajikLicenseInputError(`${field}.${key} must be an enumerable own data property`, {
      context: { field, key },
    });
  }
  return descriptor.value;
}

function requirePositiveVersion(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
    throw new MajikLicenseInputError(`${field} must be a positive safe-integer version`, {
      context: { field },
    });
  }
  return value;
}

function getModelProtocolDescriptor(input: unknown): ProtocolVersionDescriptor | undefined {
  if (input === null || typeof input !== "object") return undefined;

  const brand = Object.getOwnPropertyDescriptor(input, MAJIK_LICENSE_DOCUMENT_MODEL);
  if (!brand) return undefined;
  if (!brand.enumerable || !("value" in brand) || brand.value !== true || !Object.isFrozen(input)) {
    throw new MajikLicenseInputError("Versioned document models must carry an immutable SDK model brand");
  }

  const property = Object.getOwnPropertyDescriptor(input, "protocolDescriptor");
  if (!property) {
    throw new MajikLicenseInputError("Versioned document models must expose protocolDescriptor");
  }
  if (!property.enumerable || !("value" in property) ||
      typeof property.get === "function" || typeof property.set === "function") {
    throw new MajikLicenseInputError("model.protocolDescriptor must be an enumerable own data property");
  }

  const descriptor = assertPlainRecord(property.value, "model.protocolDescriptor");
  assertExactKeys(
    descriptor,
    ["protocolVersion", "payloadSchemaVersion", "containerVersion"],
    "model.protocolDescriptor",
  );
  if (!Object.isFrozen(descriptor)) {
    throw new MajikLicenseInputError("model.protocolDescriptor must be immutable");
  }
  return Object.freeze({
    protocolVersion: requirePositiveVersion(
      readOwnDataProperty(descriptor, "protocolVersion", "model.protocolDescriptor"),
      "model.protocolDescriptor.protocolVersion",
    ),
    payloadSchemaVersion: requirePositiveVersion(
      readOwnDataProperty(descriptor, "payloadSchemaVersion", "model.protocolDescriptor"),
      "model.protocolDescriptor.payloadSchemaVersion",
    ),
    containerVersion: requirePositiveVersion(
      readOwnDataProperty(descriptor, "containerVersion", "model.protocolDescriptor"),
      "model.protocolDescriptor.containerVersion",
    ),
  });
}

function getDocumentRecord(input: unknown): Record<string, unknown> {
  const source = input instanceof MajikLicenseDocumentV1 ? input.document : input;
  return assertPlainRecord(source, "document");
}

/**
 * Explicit V1 API. Prefer the root methods for ordinary parsing so version
 * metadata is always inspected before a protocol-specific parser is selected.
 */
export class MajikLicenseV1Api {
  readonly version = 1 as const;
  readonly handler: MajikLicenseV1Handler;
  readonly factory: MajikLicenseFactory;
  readonly #limits: Partial<LicenseLimits>;

  /** Create the explicit V1 API using the registered V1 handler, shared document factory, and resolved limits. */
  constructor(handler: MajikLicenseV1Handler, factory: MajikLicenseFactory, limits: Partial<LicenseLimits>) {
    this.handler = handler;
    this.factory = factory;
    this.#limits = Object.freeze({ ...limits });
    Object.freeze(this);
  }

  /** Create a validated draft using the current default protocol. */
  createDraft(input: unknown): MajikLicenseDraft {
    return MajikLicenseFactory.createDraft(input, { limits: this.#limits });
  }

  /** Create a draft addressed to exactly one end user. */
  createSingleUserLicenseDraft(input: SingleUserLicenseDraftOptions): MajikLicenseDraft {
    return this.factory.createSingleUserLicenseDraft(input);
  }

  /** Create one draft addressed to at least two end users. */
  createMultiUserLicenseDraft(input: MultiUserLicenseDraftOptions): MajikLicenseDraft {
    return this.factory.createMultiUserLicenseDraft(input);
  }

  /** Create a draft with no expiry timestamp. */
  createPerpetualLicenseDraft(input: PerpetualLicenseDraftOptions): MajikLicenseDraft {
    return this.factory.createPerpetualLicenseDraft(input);
  }

  /** Validate and materialize a document through its exact registered protocol handler. */
  fromJSON(input: unknown): MajikLicenseDocumentV1 {
    return this.factory.fromJSON(input);
  }

  /** Decode strict JSON text, inspect its version tuple, and dispatch to the matching handler. */
  parseJSON(text: string): MajikLicenseDocumentV1 {
    return this.factory.parseJSON(text);
  }

  /** Decode one deterministic-CBOR item, inspect its version tuple, and dispatch without fallback. */
  fromCBOR(bytes: Uint8Array): MajikLicenseDocumentV1 {
    return this.factory.parseCBOR(bytes);
  }
}

/**
 * Version-aware root SDK facade.
 *
 * Serialization codecs are injected because concrete production codecs are
 * adapter dependencies. The same root instance owns protocol registration,
 * detection, parsing and explicit V1 access.
 */
export class MajikLicense {
  static readonly currentProtocolVersion = 1 as const;

  /** Explicit V1 operations for applications that intentionally target MJKLIC protocol version 1. */
  readonly v1: MajikLicenseV1Api;
  readonly #codecs: LicenseDocumentCodecs;
  readonly #limits: LicenseLimits;
  readonly #dispatcher: MajikLicenseProtocolDispatcher;
  readonly #issuer?: Pick<MajikLicenseIssuer, "issue">;

  /** Configuration for the root SDK, including codecs, optional issuance, limits, and protocol handlers. */
  constructor(options: MajikLicenseOptions) {
    if (!options || typeof options !== "object") {
      throw new MajikLicenseConfigurationError("MajikLicense requires codec and protocol configuration");
    }
    if (options.additionalProtocolHandlers !== undefined &&
        !Array.isArray(options.additionalProtocolHandlers)) {
      throw new MajikLicenseConfigurationError("additionalProtocolHandlers must be an array");
    }
    if (options.issuer !== undefined &&
        (!options.issuer || typeof options.issuer.issue !== "function")) {
      throw new MajikLicenseConfigurationError("issuer must expose an issue(draft, options?) method");
    }
    this.#issuer = options.issuer;
    this.#codecs = options.codecs;
    this.#limits = resolveLicenseLimits(options.limits);

    const factory = new MajikLicenseFactory(this.#codecs, { limits: this.#limits });
    const canonicalizer = options.v1Canonicalizer ??
      new DeterministicCborV1PayloadCanonicalizer(this.#codecs.cbor, this.#limits);
    const v1WireCodec = new MajikLicenseV1CborWireCodec(this.#codecs.cbor, { limits: this.#limits });
    const v1Handler = new MajikLicenseV1Handler(canonicalizer, this.#limits, v1WireCodec);

  /** Explicit V1 operations for applications that intentionally target MJKLIC protocol version 1. */
    this.v1 = new MajikLicenseV1Api(v1Handler, factory, this.#limits);
    this.#dispatcher = new MajikLicenseProtocolDispatcher([
      v1Handler,
      ...(options.additionalProtocolHandlers ?? []),
    ]);
    Object.freeze(this);
  }

  /**
   * Read the explicitly declared version tuple from a parsed document/model.
   * This method does not decode JSON text or CBOR bytes.
   */
  static getProtocolDescriptor(input: unknown): ProtocolVersionDescriptor {
    const modelDescriptor = getModelProtocolDescriptor(input);
    if (modelDescriptor) return modelDescriptor;

    const document = getDocumentRecord(input);
    const format = readOwnDataProperty(document, "format", "document");
    if (format !== "MJKLIC") {
      throw new MajikLicenseSchemaError("Document format must be MJKLIC");
    }

    const payload = assertPlainRecord(
      readOwnDataProperty(document, "payload", "document"),
      "document.payload",
    );

    return Object.freeze({
      protocolVersion: requirePositiveVersion(
        readOwnDataProperty(document, "protocolVersion", "document"),
        "document.protocolVersion",
      ),
      payloadSchemaVersion: requirePositiveVersion(
        readOwnDataProperty(payload, "schemaVersion", "document.payload"),
        "document.payload.schemaVersion",
      ),
      containerVersion: requirePositiveVersion(
        readOwnDataProperty(document, "containerVersion", "document"),
        "document.containerVersion",
      ),
    });
  }

  /** Return the declared protocol version without parsing or validating the document. */
  static getProtocolVersion(input: unknown): number {
    return MajikLicense.getProtocolDescriptor(input).protocolVersion;
  }

  /** Expose the protocol dispatcher registered by this SDK instance. */
  get protocols(): MajikLicenseProtocolDispatcher {
    return this.#dispatcher;
  }

  /** Resolve the exact registered handler for this document's declared version tuple. */
  resolveProtocol(input: unknown): ProtocolHandler {
    return this.#dispatcher.require(MajikLicense.getProtocolDescriptor(input));
  }

  /** Validate and materialize a parsed document using its exact registered handler. */
  fromJSON(input: unknown): MajikLicenseDocumentModel {
    const inputModelDescriptor = getModelProtocolDescriptor(input);
    let source = input;
    if (inputModelDescriptor) {
      const model = input as MajikLicenseDocumentModel;
      if (typeof model.toJSON !== "function") {
        throw new MajikLicenseInputError("Versioned document models must expose toJSON()");
      }
      source = model.toJSON();
      const sourceDescriptor = MajikLicense.getProtocolDescriptor(source);
      if (
        sourceDescriptor.protocolVersion !== inputModelDescriptor.protocolVersion ||
        sourceDescriptor.payloadSchemaVersion !== inputModelDescriptor.payloadSchemaVersion ||
        sourceDescriptor.containerVersion !== inputModelDescriptor.containerVersion
      ) {
        throw new MajikLicenseInputError("Document model contents do not match its protocol descriptor");
      }
    }

    const descriptor = MajikLicense.getProtocolDescriptor(source);
    const handler = this.#dispatcher.require(descriptor);
    if (typeof handler.createModel !== "function") {
      throw new MajikLicenseConfigurationError(
        "The selected protocol handler does not register a document model factory",
        { context: { protocolVersion: handler.protocolVersion } },
      );
    }

    // The selected version handler owns validation and construction of its model.
    const model = handler.createModel(source, {
      codecs: this.#codecs,
      limits: this.#limits,
    });
    const modelDescriptor = getModelProtocolDescriptor(model);
    if (!modelDescriptor || typeof model.toJSON !== "function" || typeof model.toBytes !== "function") {
      throw new MajikLicenseConfigurationError(
        "Protocol handler returned a document model that does not satisfy the immutable model contract",
        { context: { protocolVersion: handler.protocolVersion } },
      );
    }
    if (
      modelDescriptor.protocolVersion !== descriptor.protocolVersion ||
      modelDescriptor.payloadSchemaVersion !== descriptor.payloadSchemaVersion ||
      modelDescriptor.containerVersion !== descriptor.containerVersion ||
      model.protocolVersion !== modelDescriptor.protocolVersion
    ) {
      throw new MajikLicenseConfigurationError(
        "Protocol handler returned a document model with a mismatched version descriptor",
        { context: { protocolVersion: handler.protocolVersion } },
      );
    }
    return model;
  }

  /** Decode strict JSON text, detect its declared protocol tuple, and dispatch. */
  parseJSON(text: string): MajikLicenseDocumentModel {
    if (typeof text !== "string") {
      throw new MajikLicenseParseError("JSON input must be text");
    }
    if (new TextEncoder().encode(text).byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("JSON document exceeds the configured size limit");
    }
    try {
      const decoded = this.#codecs.json.decode(text, {
        limits: this.#limits,
        rejectDuplicateObjectKeys: true,
        rejectPrototypeSensitiveKeys: true,
      });
      return this.fromJSON(decoded);
    } catch (error) {
      if (error instanceof MajikLicenseError) throw error;
      throw new MajikLicenseParseError("Unable to parse MJKLIC JSON representation", { cause: error });
    }
  }

  /** Decode one deterministic-CBOR item, detect its declared protocol tuple, and dispatch. */
  fromCBOR(bytes: Uint8Array): MajikLicenseDocumentModel {
    if (!(bytes instanceof Uint8Array)) {
      throw new MajikLicenseParseError("CBOR input must be Uint8Array");
    }
    if (bytes.byteLength === 0) {
      throw new MajikLicenseParseError("CBOR document must not be empty");
    }
    if (bytes.byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("CBOR document exceeds the configured size limit");
    }

    try {
      const decodedWire = this.#codecs.cbor.decode(bytes, {
        limits: this.#limits,
        profile: "rfc8949-core-deterministic",
        requireDeterministic: true,
        allowTags: false,
        allowIndefiniteLengths: false,
        mapKeys: "text-only",
        rejectDuplicateMapKeys: true,
        rejectTrailingData: true,
      });
      // Resolve the stable version tuple before version-specific byte-field mapping.
      const descriptor = MajikLicense.getProtocolDescriptor(decodedWire);
      const handler = this.#dispatcher.require(descriptor);
      const normalized = handler.decodeWireDocument
        ? handler.decodeWireDocument(decodedWire)
        : decodedWire;
      return this.fromJSON(normalized);
    } catch (error) {
      if (error instanceof MajikLicenseError) throw error;
      throw new MajikLicenseParseError("Unable to parse deterministic-CBOR MJKLIC document", { cause: error });
    }
  }

  /**
   * Deserialize by input representation: objects are JSON documents, strings
   * are JSON text, and Uint8Array values are deterministic-CBOR documents.
   * Protocol selection always follows the decoded document's declared tuple.
   */
  deserialize(input: unknown): MajikLicenseDocumentModel {
    if (input instanceof Uint8Array) return this.fromCBOR(input);
    if (typeof input === "string") return this.parseJSON(input);
    return this.fromJSON(input);
  }

  /** Create a draft using the current default protocol (V1 in this release). */
  createDraft(input: unknown): MajikLicenseDraft {
    return this.requireCurrentV1DraftApi().createDraft(input);
  }

  /** Create a validated draft addressed to exactly one end user. */
  createSingleUserLicenseDraft(input: SingleUserLicenseDraftOptions): MajikLicenseDraft {
    return this.requireCurrentV1DraftApi().createSingleUserLicenseDraft(input);
  }

  /** Create a validated draft addressed to two or more end users. */
  createMultiUserLicenseDraft(input: MultiUserLicenseDraftOptions): MajikLicenseDraft {
    return this.requireCurrentV1DraftApi().createMultiUserLicenseDraft(input);
  }

  /** Create a validated draft with no expiry timestamp (a perpetual license). */
  createPerpetualLicenseDraft(input: PerpetualLicenseDraftOptions): MajikLicenseDraft {
    return this.requireCurrentV1DraftApi().createPerpetualLicenseDraft(input);
  }

  /**
   * Issue an existing validated draft through the explicitly configured issuer.
   * The issuer may return a pending or finalized document according to its
   * recipient-acceptance policy.
   */
  issue(draft: MajikLicenseDraft, options?: IssueOptions): Promise<MajikLicenseDocumentV1> {
    return this.requireIssuer().issue(draft, options);
  }

  /** Create and issue a single-user license in one call. */
  issueSingleUserLicense(
    input: SingleUserLicenseDraftOptions,
    options?: IssueOptions,
  ): Promise<MajikLicenseDocumentV1> {
    return this.issue(this.createSingleUserLicenseDraft(input), options);
  }

  /** Create and issue a multi-user license in one call. */
  issueMultiUserLicense(
    input: MultiUserLicenseDraftOptions,
    options?: IssueOptions,
  ): Promise<MajikLicenseDocumentV1> {
    return this.issue(this.createMultiUserLicenseDraft(input), options);
  }

  /** Create and issue a perpetual license for one or more subjects in one call. */
  issuePerpetualLicense(
    input: PerpetualLicenseDraftOptions,
    options?: IssueOptions,
  ): Promise<MajikLicenseDocumentV1> {
    return this.issue(this.createPerpetualLicenseDraft(input), options);
  }

  /** Explicit V1 operations for applications that intentionally target MJKLIC protocol version 1. */
  private requireCurrentV1DraftApi(): MajikLicenseV1Api {
    if (MajikLicense.currentProtocolVersion !== this.v1.version) {
      throw new MajikLicenseConfigurationError("The current protocol has no registered draft facade");
    }
    return this.v1;
  }

  private requireIssuer(): Pick<MajikLicenseIssuer, "issue"> {
    if (!this.#issuer) {
      throw new MajikLicenseConfigurationError(
  /** Configuration for the root SDK, including codecs, optional issuance, limits, and protocol handlers. */
        "Issue methods require an issuer facade in MajikLicenseOptions.issuer",
      );
    }
    return this.#issuer;
  }
}

// Public protocol-neutral and version-specific building blocks.
export { MajikLicenseDraft };
export { MajikLicenseDocumentV1, MajikLicenseDocumentV1 as MajikLicenseRecordV1 };
export { MAJIK_LICENSE_DOCUMENT_MODEL };
export type { MajikLicenseDocumentModel } from "./core/model/types.js";
export type { ProtocolHandler, ProtocolModelContext, ProtocolVersionDescriptor } from "./protocol/protocol-handler.js";
export type { LicenseLimits, LicenseDocumentCodecs };
export { MajikLicenseFactory };
export { MajikLicenseIssuer } from "./issuer/majik-license-issuer.js";
export { MajikLicenseRecipient } from "./recipient/majik-license-recipient.js";
export { MajikLicenseVerifier } from "./verifier/majik-license-verifier.js";
export { MajikLicenseRuntime } from "./runtime/majik-license-runtime.js";
export { MajikLicenseProtocolDispatcher, MajikLicenseV1Handler };
export * from "./activation/index.js";
export * from "./provisioning/index.js";
export * from "./core/types/activation.js";
