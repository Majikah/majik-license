import { MajikKey, type KeyId } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  resolveSignatureAlgorithms,
} from "@majikah/majik-signature";
import {
  MajikLicenseAuthorizationError,
  MajikLicenseConfigurationError,
  MajikLicenseCryptoError,
  MajikLicenseInputError,
  MajikLicensePolicyError,
} from "../../core/errors/index.js";
import { assertDenseArray, assertString } from "../../core/validation/guards.js";
import type { SubjectId } from "../../core/types/common.js";
import type { PublicKeyDescriptor, SubjectKeyBinding } from "../../core/types/key.js";
import { encodeBase64Url } from "../../core/utils/encoding.js";
import type {
  LocalSignatureComponent,
  LocalSignatureRequest,
  MajikKeyAdapter,
} from "./types.js";

  /** Configuration for mapping an authenticated subject ID to a local Majik Key handle and its advertised algorithms. */
export interface MajikKeyProviderAdapterOptions {
  /** Resolve a locally held MajikKey for the authenticated application subject. */
  readonly resolveKey: (
    subjectId: SubjectId,
  ) => MajikKey | undefined | Promise<MajikKey | undefined>;
  /** Complete signing-key set advertised in the returned subject binding. */
  readonly algorithms?: readonly string[];
  /** Experimental signature algorithms are never enabled implicitly. */
  readonly allowExperimental?: boolean;
}

function resolveHandlers(
  requested: readonly string[],
  allowExperimental: boolean,
): ReturnType<typeof resolveSignatureAlgorithms> {
  assertDenseArray<string>(requested, "requiredAlgorithms", 32, 1);
  const copy = Array.from(requested);
  let handlers: ReturnType<typeof resolveSignatureAlgorithms>;
  try {
    handlers = resolveSignatureAlgorithms(copy);
  } catch (error) {
    throw new MajikLicensePolicyError(
      "The requested signature algorithm set is not supported by the installed Majik Signature registry",
      { cause: error },
    );
  }
  const experimental = handlers.filter((handler) => handler.status === "experimental");
  if (experimental.length > 0 && !allowExperimental) {
    throw new MajikLicensePolicyError(
      "Experimental signature algorithms require explicit adapter opt-in",
      { context: { algorithms: experimental.map((handler) => handler.keyId).join(",") } },
    );
  }
  return handlers;
}

/**
 * Concrete local Majik Key provider.
 *
 * The adapter resolves an authenticated subject to a MajikKey handle, publishes
 * only public signing-key descriptors, and signs challenge/statement bytes with
 * Majik Signature's registered primitives. Private-key bytes never leave the
 * key handle or appear in an adapter result.
 */
export class MajikKeyProviderAdapter implements MajikKeyAdapter {
  /** Configuration for mapping an authenticated subject ID to a local Majik Key handle and its advertised algorithms. */
  readonly #resolveKey: MajikKeyProviderAdapterOptions["resolveKey"];
  readonly #algorithmIds: readonly KeyId[];
  readonly #allowExperimental: boolean;

  /** Configuration for mapping an authenticated subject ID to a local Majik Key handle and its advertised algorithms. */
  constructor(options: MajikKeyProviderAdapterOptions) {
    if (!options || typeof options.resolveKey !== "function") {
      throw new MajikLicenseConfigurationError(
        "MajikKeyProviderAdapter requires a subject-to-key resolver",
      );
    }
    this.#allowExperimental = options.allowExperimental === true;
    const handlers = resolveHandlers(
      options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS,
      this.#allowExperimental,
    );
    this.#algorithmIds = Object.freeze(
      handlers.map((handler) => handler.keyId),
    );
    this.#resolveKey = options.resolveKey;
    Object.freeze(this);
  }

  /** Return the configured subject key's public descriptors without inventing enrollment provenance. */
  async getSubjectKeyBindings(
    subjectId: SubjectId,
  ): Promise<readonly SubjectKeyBinding[]> {
    assertString(subjectId, "subjectId", 256);
    const key = await this.#getKey(subjectId);
    if (!key.hasKeys(this.#algorithmIds)) {
      throw new MajikLicensePolicyError(
        "The resolved MajikKey does not contain the complete configured signing-key set",
        { context: { subjectId, requiredAlgorithms: this.#algorithmIds.join(",") } },
      );
    }

    const keys: PublicKeyDescriptor[] = this.#algorithmIds.map((algorithmId) => ({
      keyId: algorithmId,
      algorithmId,
      encoding: "base64url",
      publicKey: encodeBase64Url(key.getPublicKey(algorithmId)),
    }));

    const binding: SubjectKeyBinding = Object.freeze({
      fingerprint: key.fingerprint,
      keys: Object.freeze(keys),
    });
    // No enrollment timestamp or proof ID is fabricated by a key lookup adapter.
    return Object.freeze([binding]);
  }

  /** Create the requested detached signature components through the resolved local Majik Key handle. */
  async sign(
    request: LocalSignatureRequest,
  ): Promise<readonly LocalSignatureComponent[]> {
    if (!request || typeof request !== "object") {
      throw new MajikLicenseInputError("Local signature request must be an object");
    }
    assertString(request.subjectId, "request.subjectId", 256);
    assertString(request.keyFingerprint, "request.keyFingerprint", 256);
    if (!(request.message instanceof Uint8Array)) {
      throw new MajikLicenseInputError("request.message must be a Uint8Array");
    }
    if (
      request.purpose !== "recipient-acceptance" &&
      request.purpose !== "subject-proof"
    ) {
      throw new MajikLicenseInputError("Unsupported local signature purpose");
    }

    const handlers = resolveHandlers(
      request.requiredAlgorithms,
      this.#allowExperimental,
    );
    const algorithmIds = handlers.map((handler) => handler.keyId);
    if (algorithmIds.some((id) => !this.#algorithmIds.includes(id))) {
      throw new MajikLicensePolicyError(
        "The requested signing algorithms are not part of this provider's advertised key binding",
      );
    }

    const key = await this.#getKey(request.subjectId);
    if (key.fingerprint !== request.keyFingerprint) {
      throw new MajikLicenseAuthorizationError(
        "The resolved MajikKey fingerprint does not match the requested subject key binding",
      );
    }
    if (key.isLocked) {
      throw new MajikLicenseCryptoError(
        "The resolved MajikKey is locked; unlock it before signing",
      );
    }
    if (!key.hasKeys(algorithmIds)) {
      throw new MajikLicensePolicyError(
        "The resolved MajikKey is missing one or more required signing algorithms",
        { context: { requiredAlgorithms: algorithmIds.join(",") } },
      );
    }

    const message = Uint8Array.from(request.message);
    const components: LocalSignatureComponent[] = [];
    try {
      for (const handler of handlers) {
        const pair = key.getKeypair(handler.keyId);
        if (pair.purpose !== "signature" || pair.algorithm !== handler.keyId) {
          throw new MajikLicenseCryptoError(
            `MajikKeypair purpose or algorithm does not match ${handler.keyId}`,
          );
        }

        // MajikKeypair.private is a live view into the owning account. Give the
        // primitive a short-lived copy and wipe our copy even if signing fails.
        const privateKey = Uint8Array.from(pair.private);
        let signature: Uint8Array;
        try {
          signature = await handler.sign({ message, privateKey });
        } finally {
          privateKey.fill(0);
        }
        components.push(Object.freeze({
          keyId: handler.keyId,
          algorithmId: handler.keyId,
          signature: encodeBase64Url(signature),
          encoding: "base64url",
        }));
      }
    } catch (error) {
      if (
        error instanceof MajikLicenseAuthorizationError ||
        error instanceof MajikLicenseConfigurationError ||
        error instanceof MajikLicenseCryptoError ||
        error instanceof MajikLicenseInputError ||
        error instanceof MajikLicensePolicyError
      ) {
        throw error;
      }
      throw new MajikLicenseCryptoError(
        "Unable to create the requested local Majik Key signature components",
        { cause: error },
      );
    } finally {
      message.fill(0);
    }

    return Object.freeze(components);
  }

  async #getKey(subjectId: SubjectId): Promise<MajikKey> {
    let key: MajikKey | undefined;
    try {
      key = await this.#resolveKey(subjectId);
    } catch (error) {
      throw new MajikLicenseAuthorizationError(
        "Unable to resolve a local MajikKey for the requested subject",
        { cause: error },
      );
    }
    if (!(key instanceof MajikKey)) {
      throw new MajikLicenseAuthorizationError(
        "No local MajikKey is configured for the requested subject",
      );
    }
    return key;
  }
}
