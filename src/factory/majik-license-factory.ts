import { MajikLicenseError, MajikLicenseInputError, MajikLicenseParseError, MajikLicenseLimitError } from "../core/errors/index.js";
import { resolveLicenseLimits, type LicenseLimits } from "../core/limits.js";
import { MajikLicenseDraft } from "../core/model/majik-license-draft.js";
import { MajikLicense } from "../core/model/majik-license.js";
import { validateLicenseDocumentV1 } from "../core/validation/document-validator.js";
import type { FactoryOptions, SerializationOptions } from "../core/types/options.js";
import type { LicenseDocumentCodecs } from "./types.js";
import type { MjklicDocumentV1 } from "../core/types/document.js";

/** The single validated construction and document-parsing boundary. */
export class MajikLicenseFactory {
  readonly #codecs: LicenseDocumentCodecs;
  readonly #limits: LicenseLimits;

  constructor(codecs: LicenseDocumentCodecs, options: FactoryOptions = {}) {
    this.#codecs = codecs;
    this.#limits = resolveLicenseLimits(options.limits);
  }

  static createDraft(input: unknown, options: FactoryOptions = {}): MajikLicenseDraft {
    return MajikLicenseDraft.create(input, options.limits);
  }

  fromJSON(input: unknown): MajikLicense {
    const document = validateLicenseDocumentV1(input, this.#limits);
    return MajikLicense.fromValidatedDocument(document, this.#codecs, this.#limits);
  }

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

  parseCBOR(bytes: Uint8Array): MajikLicense {
    if (!(bytes instanceof Uint8Array)) throw new MajikLicenseParseError("CBOR input must be Uint8Array");
    if (bytes.byteLength === 0 || bytes.byteLength > this.#limits.maxDocumentBytes) {
      throw new MajikLicenseLimitError("CBOR document exceeds the configured size limit");
    }
    try {
      const decoded = this.#codecs.cbor.decode(bytes, {
        limits: this.#limits,
        profile: "rfc8949-core-deterministic",
        requireDeterministic: true,
        allowTags: false,
        allowIndefiniteLengths: false,
        mapKeys: "text-only",
        rejectDuplicateMapKeys: true,
        rejectTrailingData: true,
      });
      const document = validateLicenseDocumentV1(decoded, this.#limits);
      return MajikLicense.fromValidatedDocument(document, this.#codecs, this.#limits);
    } catch (error) {
      if (error instanceof MajikLicenseError) throw error;
      throw new MajikLicenseParseError("Unable to parse deterministic-CBOR MJKLIC document", { cause: error });
    }
  }

  parse(bytes: Uint8Array, options: SerializationOptions): MajikLicense {
    if (!options || (options.format !== "cbor" && options.format !== "mjklic")) {
      throw new MajikLicenseInputError("An explicit supported binary format is required");
    }
    if (options.format === "cbor" || options.format === "mjklic") return this.parseCBOR(bytes);
    throw new MajikLicenseParseError("An explicit supported binary format is required");
  }

  toDocument(input: MjklicDocumentV1): MajikLicense {
    return this.fromJSON(input);
  }
}
