import { MajikLicenseError, MajikLicenseInputError, MajikLicenseConfigurationError, MajikLicenseParseError, MajikLicenseLimitError } from "../core/errors/index.js";
import { resolveLicenseLimits, type LicenseLimits } from "../core/limits.js";
import { MajikLicenseDraft } from "../core/model/majik-license-draft.js";
import { MajikLicense } from "../core/model/majik-license.js";
import type { FactoryOptions, SerializationOptions } from "../core/types/options.js";
import type {
  LicenseDocumentCodecs,
  MultiUserLicenseDraftOptions,
  PerpetualLicenseDraftOptions,
  SingleUserLicenseDraftOptions,
} from "./types.js";
import type { MjklicDocumentV1 } from "../core/types/document.js";
import { MajikLicenseV1CborWireCodec } from "../protocol/v1/cbor-wire-codec.js";
import { assertPlainRecord } from "../core/validation/guards.js";

function copyProfileRecord(value: unknown, field: string): Record<string, unknown> {
  const source = assertPlainRecord(value, field);
  const copy: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const key of Reflect.ownKeys(source)) {
    if (typeof key !== "string") {
      throw new MajikLicenseInputError(`${field} must not contain symbol keys`);
    }
    const descriptor = Object.getOwnPropertyDescriptor(source, key);
    if (!descriptor || !descriptor.enumerable || !("value" in descriptor) ||
        descriptor.get !== undefined || descriptor.set !== undefined) {
      throw new MajikLicenseInputError(`${field} must contain enumerable own data properties only`, {
        context: { field, key },
      });
    }
    copy[key] = descriptor.value;
  }
  return copy;
}

/** The single validated construction and document-parsing boundary. */
export class MajikLicenseFactory {
  readonly #codecs: LicenseDocumentCodecs;
  readonly #limits: LicenseLimits;
  readonly #wireCodec: MajikLicenseV1CborWireCodec;

  /** Create a factory with strict JSON and deterministic-CBOR codecs and optional limits. */
  constructor(codecs: LicenseDocumentCodecs, options: FactoryOptions = {}) {
    if (!codecs || typeof codecs.cbor?.encode !== "function" ||
        typeof codecs.cbor?.decode !== "function" ||
        typeof codecs.json?.encode !== "function" ||
        typeof codecs.json?.decode !== "function") {
      throw new MajikLicenseConfigurationError("Factory requires deterministic-CBOR and strict-JSON codec implementations");
    }
    this.#codecs = codecs;
    this.#limits = resolveLicenseLimits(options.limits);
    this.#wireCodec = new MajikLicenseV1CborWireCodec(codecs.cbor, { limits: this.#limits });
  }

  /** Validate untrusted V1 payload claims and create an unsigned draft. */
  static createDraft(input: unknown, options: FactoryOptions = {}): MajikLicenseDraft {
    return MajikLicenseDraft.create(input, options.limits);
  }

  /** Create a draft addressed to exactly one end user. */
  createSingleUserLicenseDraft(input: SingleUserLicenseDraftOptions): MajikLicenseDraft {
    const claims = copyProfileRecord(input, "singleUserLicense");
    const subject = claims.subject;
    delete claims.subject;
    return MajikLicenseFactory.createDraft({
      ...claims,
      schema: "MJKLIC-PAYLOAD",
      schemaVersion: 1,
      subjects: [subject],
    }, { limits: this.#limits });
  }

  /** Create a draft addressed to at least two end users. */
  createMultiUserLicenseDraft(input: MultiUserLicenseDraftOptions): MajikLicenseDraft {
    const claims = copyProfileRecord(input, "multiUserLicense");
    const subjects = claims.subjects;
    if (!Array.isArray(subjects) || subjects.length < 2) {
      throw new MajikLicenseInputError("Multi-user license options must include at least two subjects");
    }
    delete claims.subjects;
    return MajikLicenseFactory.createDraft({
      ...claims,
      schema: "MJKLIC-PAYLOAD",
      schemaVersion: 1,
      subjects,
    }, { limits: this.#limits });
  }

  /** Create a draft without an expiry timestamp; other validity rules still apply. */
  createPerpetualLicenseDraft(input: PerpetualLicenseDraftOptions): MajikLicenseDraft {
    const claims = copyProfileRecord(input, "perpetualLicense");
    const validity = copyProfileRecord(claims.validity, "perpetualLicense.validity");
    if (Object.hasOwn(validity, "expiresAt")) {
      throw new MajikLicenseInputError("Perpetual license validity must not include expiresAt");
    }
    delete claims.validity;
    return MajikLicenseFactory.createDraft({
      ...claims,
      schema: "MJKLIC-PAYLOAD",
      schemaVersion: 1,
      validity,
    }, { limits: this.#limits });
  }

  /** Validate a decoded document object and return an immutable license model. */
  fromJSON(input: unknown): MajikLicense {
    return MajikLicense.fromDocument(input, this.#codecs, this.#limits);
  }

  /** Strictly parse JSON text and validate the resulting document. */
  parseJSON(text: string): MajikLicense {
    if (typeof text !== "string") throw new MajikLicenseParseError("JSON input must be text");
    if (new TextEncoder().encode(text).byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("JSON document exceeds the configured size limit");
    }
    try {
      const decoded = this.#codecs.json.decode(text, { limits: this.#limits, rejectDuplicateObjectKeys: true, rejectPrototypeSensitiveKeys: true });
      return this.fromJSON(decoded);
    } catch (error) {
      if (error instanceof MajikLicenseError) throw error;
      throw new MajikLicenseParseError("Unable to parse MJKLIC JSON representation", { cause: error });
    }
  }

  /** Decode and validate a deterministic-CBOR MJKLIC document. */
  parseCBOR(bytes: Uint8Array): MajikLicense {
    if (!(bytes instanceof Uint8Array)) throw new MajikLicenseParseError("CBOR input must be Uint8Array");
    if (bytes.byteLength === 0) {
      throw new MajikLicenseParseError("CBOR document must not be empty");
    }
    if (bytes.byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("CBOR document exceeds the configured size limit");
    }
    try {
      const document = this.#wireCodec.decode(bytes);
      return MajikLicense.fromDocument(document, this.#codecs, this.#limits);
    } catch (error) {
      if (error instanceof MajikLicenseError) throw error;
      throw new MajikLicenseParseError("Unable to parse deterministic-CBOR MJKLIC document", { cause: error });
    }
  }

  /** Parse bytes using an explicitly selected supported binary format. */
  parse(bytes: Uint8Array, options: SerializationOptions): MajikLicense {
    if (!options || (options.format !== "cbor" && options.format !== "mjklic")) {
      throw new MajikLicenseInputError("An explicit supported binary format is required");
    }
    if (options.format === "cbor" || options.format === "mjklic") return this.parseCBOR(bytes);
    throw new MajikLicenseParseError("An explicit supported binary format is required");
  }

  /** Validate and materialize a typed MJKLIC V1 document. */
  toDocument(input: MjklicDocumentV1): MajikLicense {
    return this.fromJSON(input);
  }
}
