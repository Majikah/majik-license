import type { KeyFingerprint, SubjectId } from "../../core/types/common.js";
import type { SubjectKeyBinding } from "../../core/types/key.js";

export interface LocalSignatureRequest {
  readonly subjectId: SubjectId;
  readonly keyFingerprint: KeyFingerprint;
  readonly message: Uint8Array;
  readonly requiredAlgorithms: readonly string[];
  readonly purpose: "recipient-acceptance" | "subject-proof";
}

export interface LocalSignatureComponent {
  readonly keyId: string;
  readonly algorithmId: string;
  readonly signature: string;
  readonly encoding: "base64url";
}

/**
 * Key-management port. Implementations sign through local key handles and
 * MUST NOT expose or export private key bytes to MajikLicense.
 */
export interface MajikKeyProvider {
  /** Return public key descriptors for the authenticated subject without exposing private key bytes. */
  getSubjectKeyBindings(subjectId: SubjectId): Promise<readonly SubjectKeyBinding[]>;
  /** Sign the exact purpose-bound message with the subject's local key handle and return encoded signature components. */
  sign(request: LocalSignatureRequest): Promise<readonly LocalSignatureComponent[]>;
}

export interface MajikKeyAdapter extends MajikKeyProvider {}
