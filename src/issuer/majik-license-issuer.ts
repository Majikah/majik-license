import { MajikLicenseAuthorizationError, MajikLicenseConfigurationError, MajikLicenseInputError, MajikLicensePolicyError } from "../core/errors/index.js";
import { MajikLicenseDraft } from "../core/model/majik-license-draft.js";
import { MajikLicense } from "../core/model/majik-license.js";
import type { IssueOptions } from "../core/types/options.js";
import type { LicensePayloadV1 } from "../core/types/payload.js";
import type { SubjectEnrollmentChallengeV1 } from "../core/types/subject-enrollment.js";
import type { CreateSubjectEnrollmentChallengeOptions } from "./types.js";
import type { GeneratedRecipientKeyIssueResult } from "../provisioning/types.js";
import {
  assertRecipientKeyRecoveryProfileDescriptor,
  assertRecipientKeyRecoveryProfileMatches,
  assertRecipientKeyRecoveryProfileRequest,
} from "../provisioning/recovery-profile.js";
import type { IssueWithGeneratedRecipientKeyOptions, MajikLicenseIssuerPort } from "./types.js";

function equalJson(left: unknown, right: unknown): boolean {
  if (Object.is(left, right)) return true;
  if (left === null || right === null || typeof left !== "object" || typeof right !== "object") {
    return false;
  }
  if (Array.isArray(left) || Array.isArray(right)) {
    if (!Array.isArray(left) || !Array.isArray(right) || left.length !== right.length) return false;
    return left.every((value: unknown, index: number) => equalJson(value, right[index]));
  }
  const leftRecord = left as Record<string, unknown>;
  const rightRecord = right as Record<string, unknown>;
  const leftKeys = Object.keys(leftRecord).sort();
  const rightKeys = Object.keys(rightRecord).sort();
  if (leftKeys.length !== rightKeys.length ||
      !leftKeys.every((key, index) => key === rightKeys[index])) return false;
  return leftKeys.every((key) => equalJson(leftRecord[key], rightRecord[key]));
}

function removeProvisionedKeyBinding(
  payload: LicensePayloadV1,
  originalPayload: LicensePayloadV1,
  subjectId: string,
  keyFingerprint: string,
): { readonly payload: LicensePayloadV1; readonly matches: number } {
  let matches = 0;
  const originalSubject = originalPayload.subjects.find((subject) => subject.subjectId === subjectId);
  const subjects = payload.subjects.map((subject) => {
    if (subject.subjectId !== subjectId || subject.keyBindings === undefined) return subject;
    const keyBindings = subject.keyBindings.filter((binding) => {
      if (binding.fingerprint !== keyFingerprint) return true;
      matches += 1;
      return false;
    });
    if (originalSubject?.keyBindings === undefined && keyBindings.length === 0) {
      const withoutKeyBindings = { ...subject };
      delete withoutKeyBindings.keyBindings;
      return withoutKeyBindings;
    }
    return { ...subject, keyBindings };
  });
  return { payload: { ...payload, subjects }, matches };
}

/** Issuer boundary; concrete cryptographic orchestration is supplied by the V1 protocol service. */
export class MajikLicenseIssuer {
  readonly #port: MajikLicenseIssuerPort;

  constructor(port: MajikLicenseIssuerPort) {
    this.#port = port;
    Object.freeze(this);
  }

  issue(draft: MajikLicenseDraft, options?: IssueOptions): Promise<MajikLicense> {
    if (!(draft instanceof MajikLicenseDraft)) throw new MajikLicenseInputError("issue requires a MajikLicenseDraft created by the factory");
    return this.#port.issue(draft, options);
  }

  createSubjectEnrollmentChallenge(
    draft: MajikLicenseDraft,
    options: CreateSubjectEnrollmentChallengeOptions,
  ): Promise<SubjectEnrollmentChallengeV1> {
    if (!(draft instanceof MajikLicenseDraft)) {
      throw new MajikLicenseInputError(
        "createSubjectEnrollmentChallenge requires a MajikLicenseDraft created by the factory",
      );
    }
    if (typeof this.#port.createSubjectEnrollmentChallenge !== "function") {
      throw new MajikLicenseConfigurationError(
        "Configured issuer does not support subject enrollment challenge issuance",
      );
    }
    return this.#port.createSubjectEnrollmentChallenge(draft, options);
  }

  async issueWithGeneratedRecipientKey(
    draft: MajikLicenseDraft,
    options: IssueWithGeneratedRecipientKeyOptions,
  ): Promise<GeneratedRecipientKeyIssueResult> {
    if (!(draft instanceof MajikLicenseDraft)) {
      throw new MajikLicenseInputError("issueWithGeneratedRecipientKey requires a MajikLicenseDraft created by the factory");
    }
    if (!options || typeof options !== "object" || typeof options.subjectId !== "string" || options.subjectId.length === 0) {
      throw new MajikLicenseInputError("issueWithGeneratedRecipientKey requires a non-empty subjectId");
    }
    if (draft.payload.subjectProofPolicy && draft.payload.subjectProofPolicy.mode !== "none") {
      throw new MajikLicensePolicyError(
        "Generated-recipient-key issuance requires subjectProofPolicy to be omitted or none; activation proof is handled separately",
      );
    }
    if (draft.payload.acceptancePolicy.mode !== "none") {
      throw new MajikLicenseAuthorizationError(
        "Generated-recipient-key issuance is available only when recipient acceptance mode is none",
      );
    }
    if (draft.payload.subjects.length !== 1 || draft.payload.subjects[0]?.subjectId !== options.subjectId) {
      throw new MajikLicensePolicyError(
        "Generated-recipient-key issuance currently requires a single-subject draft matching options.subjectId",
      );
    }
    if (typeof options.recipientKeyProvisioner?.generateRecipientKey !== "function") {
      throw new MajikLicenseConfigurationError("A dedicated RecipientKeyProvisioningProvider is required");
    }
    if (options.recoveryProfile !== undefined) {
      assertRecipientKeyRecoveryProfileRequest(options.recoveryProfile);
    }

    const result = await this.#port.issueWithGeneratedRecipientKey(draft, options);
    const material = result?.recipientProvisioning;
    const discardMaterial = (): void => {
      try {
        if (material && typeof material.dispose === "function") {
          material.dispose();
        }
      } catch {
        // Preserve the original validation/port error; cleanup is best-effort.
      }
    };

    try {
      if (!(result?.license instanceof MajikLicense)) {
        throw new MajikLicenseConfigurationError("Provisioning issuer port must return a MajikLicense");
      }
      if (!result.license.isFinalized) {
        throw new MajikLicensePolicyError("Generated-recipient-key issuance must return a finalized license");
      }
      if (result.license.payload.licenseId !== draft.payload.licenseId ||
          result.license.payload.issuer.issuerId !== draft.payload.issuer.issuerId) {
        throw new MajikLicensePolicyError("Provisioned license must retain the draft license and issuer identity");
      }
      if (result.license.payload.acceptancePolicy.mode !== "none") {
        throw new MajikLicensePolicyError("Generated-recipient-key issuance must not change the signed acceptance policy");
      }
      if (result.license.payload.activationPolicy.mode !== draft.payload.activationPolicy.mode) {
        throw new MajikLicensePolicyError("Generated-recipient-key issuance must preserve the signed activation policy");
      }
      if (!equalJson(result.license.metadata, draft.metadata)) {
        throw new MajikLicensePolicyError("Generated-recipient-key issuance must preserve draft display metadata");
      }
      if (!material ||
          typeof material.keyFingerprint !== "string" || material.keyFingerprint.length === 0 ||
          typeof material.takeMnemonic !== "function" ||
          typeof material.dispose !== "function") {
        throw new MajikLicenseConfigurationError("Provisioning result must expose a valid one-time recovery-material handle");
      }
      assertRecipientKeyRecoveryProfileDescriptor(material);
      assertRecipientKeyRecoveryProfileMatches(options.recoveryProfile, material);
      if (typeof (material as { toJSON?: unknown }).toJSON === "function") {
        throw new MajikLicenseConfigurationError(
          "Recovery material must not expose a generic toJSON method",
        );
      }
      const publicMaterialFields = new Set([
        "keyFingerprint",
        "recoveryProfileId",
        "mnemonicLanguage",
        "entropyBits",
        "wordCount",
        "takeMnemonic",
        "dispose",
      ]);
      const enumerableSecretField = Object.keys(material).some((key) => {
        // Profile ID, language, entropy, and word count are explicitly public
        // descriptor fields. A mnemonic/seed/private-key value remains forbidden.
        if (publicMaterialFields.has(key)) return false;
        return /(mnemonic|seed|private.?key|recovery.?phrase|secret)/i.test(key);
      });
      if (enumerableSecretField) {
        throw new MajikLicenseConfigurationError(
          "Recovery material must be exposed through takeMnemonic(), not enumerable secret properties",
        );
      }
      const draftSubject = draft.payload.subjects[0];
      if (!draftSubject) {
        throw new MajikLicensePolicyError("Generated-recipient-key issuance requires exactly one draft subject");
      }
      if (draftSubject.keyBindings?.some((binding) => binding.fingerprint === material.keyFingerprint)) {
        throw new MajikLicensePolicyError(
          "Generated recipient key fingerprint must be new and cannot replace a draft key binding",
        );
      }
      if (!result.publicKeyBinding ||
          typeof result.publicKeyBinding.fingerprint !== "string" ||
          result.publicKeyBinding.fingerprint !== material.keyFingerprint) {
        throw new MajikLicensePolicyError(
          "Provisioning result public-key binding and recovery handle fingerprint must match",
        );
      }
      const provisionedSubject = result.license.payload.subjects.find(
        (subject) => subject.subjectId === options.subjectId,
      );
      const matchingBindings = provisionedSubject?.keyBindings?.filter(
        (binding) => binding.fingerprint === material.keyFingerprint,
      ) ?? [];
      const finalizedPublicKeyBinding = matchingBindings[0];
      if (matchingBindings.length !== 1 ||
          !finalizedPublicKeyBinding ||
          !equalJson(finalizedPublicKeyBinding, result.publicKeyBinding)) {
        throw new MajikLicensePolicyError(
          "Finalized license must contain exactly the provider-returned public-key binding for options.subjectId",
        );
      }
      const provisionedBinding = removeProvisionedKeyBinding(
        result.license.payload,
        draft.payload,
        options.subjectId,
        material.keyFingerprint,
      );
      if (provisionedBinding.matches !== 1) {
        throw new MajikLicensePolicyError(
          "Finalized license must contain exactly one provisioned public-key binding for options.subjectId",
        );
      }
      if (!equalJson(provisionedBinding.payload, draft.payload)) {
        throw new MajikLicensePolicyError(
          "Generated-recipient-key issuance must preserve every draft claim and add only the provisioned public-key binding",
        );
      }
      let mnemonicTaken = false;
      let disposed = false;
      const disposeOnce = (): void => {
        if (disposed) return;
        disposed = true;
        material.dispose();
      };
      const disposeBestEffort = (): void => {
        try {
          disposeOnce();
        } catch {
          // A cleanup failure must not mask the mnemonic-provider error.
        }
      };
      const guardedProvisioningMaterial = Object.freeze({
        keyFingerprint: material.keyFingerprint,
        recoveryProfileId: material.recoveryProfileId,
        mnemonicLanguage: material.mnemonicLanguage,
        entropyBits: material.entropyBits,
        wordCount: material.wordCount,
        takeMnemonic: (): string => {
          if (disposed) {
            throw new MajikLicenseAuthorizationError("Recipient recovery material has already been disposed");
          }
          if (mnemonicTaken) {
            throw new MajikLicenseAuthorizationError("Recipient recovery mnemonic can be revealed only once");
          }
          // Mark consumed before calling provider code so retries cannot leak a
          // second copy even if the provider throws after partially revealing it.
          mnemonicTaken = true;
          let mnemonic: unknown;
          try {
            mnemonic = material.takeMnemonic();
          } catch (error) {
            disposeBestEffort();
            throw error;
          }
          if (typeof mnemonic !== "string" || mnemonic.trim().length === 0) {
            disposeBestEffort();
            throw new MajikLicenseConfigurationError("Provisioning provider returned an empty or invalid recovery mnemonic");
          }
          return mnemonic;
        },
        dispose: disposeOnce,
      });
      return Object.freeze({
        license: result.license,
        publicKeyBinding: finalizedPublicKeyBinding,
        recipientProvisioning: guardedProvisioningMaterial,
      });
    } catch (error) {
      discardMaterial();
      throw error;
    }
  }

  collectAcceptance(currentPending: MajikLicense, recipientResponse: MajikLicense): Promise<MajikLicense> {
    if (currentPending.isFinalized) throw new MajikLicenseAuthorizationError("Cannot collect acceptance into a finalized license");
    if (recipientResponse.isFinalized) throw new MajikLicenseAuthorizationError("Recipient response must be an unsealed pending license");
    if (currentPending.payload.licenseId !== recipientResponse.payload.licenseId) {
      throw new MajikLicenseAuthorizationError("Recipient response belongs to a different license");
    }
    return this.#port.collectAcceptance(currentPending, recipientResponse);
  }

  finalize(pending: MajikLicense): Promise<MajikLicense> {
    if (pending.isFinalized) throw new MajikLicenseAuthorizationError("License is already finalized");
    return this.#port.finalize(pending);
  }
}
