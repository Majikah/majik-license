import { validateLicenseDocumentV1 } from "../../core/validation/document-validator.js";
import { validateLicensePayloadV1 } from "../../core/validation/payload-validator.js";
import type { LicenseLimits } from "../../core/limits.js";
import type { LicensePayloadV1 } from "../../core/types/payload.js";
import type { MjklicDocumentV1 } from "../../core/types/document.js";
import type { ProtocolHandler } from "../protocol-handler.js";
import type { V1PayloadCanonicalizer } from "./canonical.js";

/** V1 handler binds version metadata and validation to an injected canonicalizer. */
export class MajikLicenseV1Handler implements ProtocolHandler<LicensePayloadV1, MjklicDocumentV1> {
  readonly protocolVersion = 1;
  readonly supportedPayloadSchemaVersions = Object.freeze([1]);
  readonly supportedContainerVersions = Object.freeze([1]);
  readonly #canonicalizer: V1PayloadCanonicalizer;
  readonly #limits: Partial<LicenseLimits>;

  constructor(canonicalizer: V1PayloadCanonicalizer, limits: Partial<LicenseLimits> = {}) {
    this.#canonicalizer = canonicalizer;
    this.#limits = Object.freeze({ ...limits });
  }

  validatePayload(input: unknown): LicensePayloadV1 {
    return validateLicensePayloadV1(input, this.#limits);
  }

  validateDocument(input: unknown): MjklicDocumentV1 {
    return validateLicenseDocumentV1(input, this.#limits);
  }

  canonicalizePayload(payload: LicensePayloadV1): Uint8Array {
    return this.#canonicalizer.encode(this.validatePayload(payload));
  }
}
